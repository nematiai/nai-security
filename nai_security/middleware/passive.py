"""Read-only inspection of our own responses for things that must not leak.

Opt-in: this only runs if you add it to MIDDLEWARE. It never rewrites a body —
a match is recorded as a SecurityLog alert and nothing else.
"""

import logging
import re

from django.conf import settings as django_settings

from ..models import SecurityLog, SecuritySettings
from ..utils import get_client_ip

logger = logging.getLogger(__name__)

DEFAULT_MAX_SCAN_BYTES = 65536
SCANNED_CONTENT_TYPES = ('text/html', 'text/plain', 'application/json')

BODY_RULES = (
    (
        'INTERNAL_IP',
        re.compile(
            r"\b(?:10\.\d{1,3}|192\.168|127\.\d{1,3}|169\.254|172\.(?:1[6-9]|2\d|3[01]))"
            r"\.\d{1,3}\.\d{1,3}\b"
        ),
    ),
    (
        'DBMS_ERROR',
        re.compile(
            r"you have an error in your sql syntax|unclosed quotation mark|ORA-\d{5}|"
            r"SQLSTATE\[|psycopg2\.|sqlite3\.OperationalError|pg_query\(\)",
            re.IGNORECASE,
        ),
    ),
    (
        'STACK_TRACE',
        re.compile(
            r"Traceback \(most recent call last\)|\bat java\.\w|\.php on line \d+|"
            r"django\.core\.exceptions",
            re.IGNORECASE,
        ),
    ),
    ('PRIVATE_KEY', re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    (
        'SECRET_IN_COMMENT',
        re.compile(r"<!--[^>]{0,400}?\b(password|passwd|secret|api[_-]?key|token)\b\s*[:=]", re.IGNORECASE),
    ),
)

REQUIRED_HTML_HEADERS = (
    'X-Content-Type-Options',
    'X-Frame-Options',
    'Referrer-Policy',
    'Content-Security-Policy',
)

RULE_SEVERITY = {
    'PRIVATE_KEY': 'critical',
    'DBMS_ERROR': 'high',
    'STACK_TRACE': 'high',
    'SECRET_IN_COMMENT': 'high',
    'INTERNAL_IP': 'medium',
    'MISSING_HEADERS': 'low',
}


def _max_bytes() -> int:
    return getattr(django_settings, 'NAI_SECURITY_PASSIVE_MAX_BYTES', DEFAULT_MAX_SCAN_BYTES)


def scan_headers(response) -> str | None:
    missing = [h for h in REQUIRED_HTML_HEADERS if h not in response]
    return 'MISSING_HEADERS:' + ','.join(missing) if missing else None


def scan_body(text: str) -> list:
    return [rule_id for rule_id, pattern in BODY_RULES if pattern.search(text)]


class PassiveScanMiddleware:
    """
    Records leaks in our own responses: internal IPs, database errors, stack
    traces, key material, secrets in HTML comments, and missing security headers.

    Never blocks and never edits the response. Streaming and file responses are
    skipped — reading them here would buffer the whole download into memory.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        try:
            self._scan(request, response)
        except Exception:
            # A reporting-only layer must never be the reason a page 500s.
            logger.exception("PASSIVE_SCAN_FAILED: %s", request.path)
        return response

    def _scan(self, request, response):
        if not SecuritySettings.get_settings().passive_scan_enabled:
            return
        if getattr(response, 'streaming', False):
            return

        content_type = (response.get('Content-Type') or '').split(';')[0].strip().lower()
        if content_type not in SCANNED_CONTENT_TYPES:
            return

        findings = scan_body(response.content[: _max_bytes()].decode('utf-8', 'replace'))
        if content_type == 'text/html' and response.status_code < 400:
            missing = scan_headers(response)
            if missing:
                findings.append(missing)
        if not findings:
            return

        severity = min(
            (RULE_SEVERITY.get(f.split(':')[0], 'low') for f in findings),
            key=lambda s: ('critical', 'high', 'medium', 'low').index(s),
        )
        SecurityLog.log_event(
            ip_address=get_client_ip(request),
            action='PASSIVE_ALERT',
            path=request.path,
            method=request.method,
            severity=severity,
            details=' '.join(findings),
            user_agent=request.META.get('HTTP_USER_AGENT', ''),
        )
        logger.warning("PASSIVE_ALERT: %s - %s", request.path, ' '.join(findings))
