"""Decoy paths and a hidden form field: nobody legitimate touches either."""

import logging

from django.conf import settings as django_settings
from django.http import HttpResponse, HttpResponseForbidden

from .models import SecurityLog
from .paths import _normalize

logger = logging.getLogger(__name__)

FAKE_LOGIN = (
    '<!doctype html><html><head><title>Log in</title></head><body><form method="post">'
    '<input name="username" autocomplete="username"><input name="password" type="password">'
    '<button type="submit">Log in</button></form></body></html>'
)
FORM_TYPES = ('application/x-www-form-urlencoded', 'multipart/form-data')


def field_name() -> str:
    return getattr(django_settings, 'NAI_SECURITY_HONEYPOT_FIELD', 'nai_hp')


def prefixes(lines: str) -> list[str]:
    return [_normalize(line.strip()) for line in lines.splitlines() if line.strip().startswith('/')]


def _on_decoy_path(request, row) -> bool:
    path = _normalize(request.path)
    return any(path == p or path.startswith(p + '/') for p in prefixes(row.honeypot_paths))


def _filled_hidden_field(request, row) -> bool:
    if not row.honeypot_field_enabled or request.method != 'POST':
        return False
    if request.content_type not in FORM_TYPES:
        return False
    return bool(request.POST.get(field_name()))


def check_honeypot(request, row, ip_address: str):
    """A response when a trap fired, else None. The decoy page answers 200 so a scanner keeps trying."""
    on_path = _on_decoy_path(request, row)
    if not on_path and not _filled_hidden_field(request, row):
        return None
    details = f"decoy path {request.path[:200]}" if on_path else "hidden form field filled"
    # A trap another site's page made the browser hit (<img>, auto-submitted form) must not block its viewers.
    allowed = ('none',) if on_path else ('none', 'same-origin')
    own_site = request.headers.get('Sec-Fetch-Site', 'none') in allowed
    SecurityLog.log_event(
        ip_address=ip_address,
        action='HONEYPOT' if own_site else 'HONEYPOT_CROSS_SITE',
        path=request.path,
        method=request.method,
        details=details,
        user_agent=request.META.get('HTTP_USER_AGENT', ''),
    )
    logger.warning("HONEYPOT: %s - %s", ip_address, details)
    if row.honeypot_auto_block and own_site:
        from .services.auto_blocker import AutoBlocker

        AutoBlocker.block_ip(ip_address, f"Honeypot: {details}")
    if on_path and request.method == 'GET':
        return HttpResponse(FAKE_LOGIN)
    return HttpResponseForbidden("Access denied")
