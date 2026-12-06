"""CSP violation reports (Django has no receiver for them), RFC 9116 security.txt and ALTCHA puzzles."""

import json
import time
from datetime import datetime
from urllib.parse import urlsplit

from django.conf import settings
from django.http import Http404, HttpResponse, HttpResponseNotFound, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from .cache import hit
from .models import SecurityLog
from .networks import ip_group
from .utils import get_client_ip
from .windows import window_key


def _violations(payload):
    """Both wire formats: report-uri's {"csp-report": {...}} and the Reporting API's list."""
    if isinstance(payload, dict) and isinstance(payload.get('csp-report'), dict):
        body = payload['csp-report']
        yield (body.get('effective-directive') or body.get('violated-directive'), body.get('blocked-uri'),
               body.get('document-uri'), body.get('source-file'), body.get('line-number'))  # fmt: skip
    elif isinstance(payload, list):
        per_post = int(settings.NAI_SECURITY_CSP_REPORTS_PER_POST)
        for item in payload[:per_post]:
            body = item.get('body') if isinstance(item, dict) and item.get('type') == 'csp-violation' else None
            if isinstance(body, dict):
                yield (body.get('effectiveDirective'), body.get('blockedURL'), body.get('documentURL'),
                       body.get('sourceFile'), body.get('lineNumber'))  # fmt: skip


@csrf_exempt
@require_POST
def csp_report(request):
    """Log each violation as CSP_VIOLATION. Unauthenticated by nature, so capped per IP group per hour."""
    length = request.META.get('CONTENT_LENGTH') or '0'
    if not length.isdigit():
        return HttpResponse(status=400)
    limit = int(settings.NAI_SECURITY_CSP_REPORT_MAX_BYTES)
    if int(length) > limit:
        return HttpResponse(status=413)
    ip_address = get_client_ip(request)
    cap = int(settings.NAI_SECURITY_CSP_REPORTS_PER_HOUR)
    if hit(window_key(f"sec_csp:{ip_group(ip_address)}", 3600, time.time()), 3600) > cap:
        return HttpResponse(status=429)
    try:
        payload = json.loads(request.body[:limit])
    except ValueError:
        return HttpResponse(status=400)
    for directive, blocked, document, source, line in _violations(payload):
        SecurityLog.log_event(
            ip_address=ip_address,
            action='CSP_VIOLATION',
            path=urlsplit(str(document or '')).path or request.path,
            method='POST',
            user_agent=request.META.get('HTTP_USER_AGENT', ''),
            details=f"{directive} blocked {blocked} on {document} ({source}:{line})"[:1000],
        )
    return HttpResponse(status=204)


def _render(value) -> str:
    if isinstance(value, datetime):
        return value.isoformat().replace('+00:00', 'Z')
    return str(value)


@require_GET
def security_txt(request):
    """NAI_SECURITY_SECURITY_TXT as a dict of RFC 9116 fields; a list value repeats the field."""
    fields = settings.NAI_SECURITY_SECURITY_TXT
    if not fields:
        return HttpResponseNotFound()
    lines = [
        f"{name}: {_render(value)}"
        for name, values in fields.items()
        for value in (values if isinstance(values, (list, tuple)) else [values])
    ]
    return HttpResponse("\n".join(lines) + "\n", content_type='text/plain; charset=utf-8')


@require_GET
def altcha_challenge(request):
    """A fresh ALTCHA puzzle for the widget's `challenge` URL; 404 unless ALTCHA is the CAPTCHA provider."""
    if settings.NAI_SECURITY_CAPTCHA_PROVIDER != 'altcha':
        raise Http404
    from .signup.altcha import new_challenge

    response = JsonResponse(new_challenge())
    response['Cache-Control'] = 'no-store'
    return response
