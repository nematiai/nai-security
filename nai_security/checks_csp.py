"""Deploy check: Django 6.0+ can send a Content-Security-Policy, so say when it does not."""

import django
from django.conf import settings
from django.core.checks import Tags, Warning, register

CSP_MIDDLEWARE = "django.middleware.csp.ContentSecurityPolicyMiddleware"
DJANGO_CSP_MIDDLEWARE = "csp.middleware.CSPMiddleware"


@register(Tags.security, deploy=True)
def check_content_security_policy(app_configs, **kwargs):
    if django.VERSION < (6, 0) or DJANGO_CSP_MIDDLEWARE in settings.MIDDLEWARE:
        return []
    if CSP_MIDDLEWARE not in settings.MIDDLEWARE:
        why = "ContentSecurityPolicyMiddleware is not in MIDDLEWARE"
    elif not (getattr(settings, "SECURE_CSP", {}) or getattr(settings, "SECURE_CSP_REPORT_ONLY", {})):
        why = "SECURE_CSP and SECURE_CSP_REPORT_ONLY are both empty"
    else:
        return []
    return [
        Warning(
            f"No Content-Security-Policy header is sent: {why}.",
            hint=f"Add '{CSP_MIDDLEWARE}' to MIDDLEWARE and set SECURE_CSP, or "
            "SECURE_CSP_REPORT_ONLY to trial a policy before enforcing it; the middleware "
            "sends nothing while both are empty. A policy added by the reverse proxy is "
            "invisible here — list this check in SILENCED_SYSTEM_CHECKS.",
            id="nai_security.W010",
        )
    ]


WEAK_SCRIPT_SOURCES = ("'unsafe-eval'", '*', 'http:', 'https:', 'data:')
STRICT_PREFIXES = ("'nonce-", "'sha256-", "'sha384-", "'sha512-", "'strict-dynamic'")


def weak_csp_sources(policy) -> list[str]:
    """What lets an injected script run under the enforced policy's script-src (else default-src)."""
    value = (policy or {}).get('script-src') or (policy or {}).get('default-src') or []
    sources = [str(s) for s in (value if isinstance(value, (list, tuple, set)) else str(value).split())]
    # A nonce or hash makes browsers ignore 'unsafe-inline', which then only serves CSP1 browsers.
    strict = any(s.startswith(STRICT_PREFIXES) or 'NONCE' in s.upper() for s in sources)
    weak = [s for s in sources if s in WEAK_SCRIPT_SOURCES]
    if "'unsafe-inline'" in sources and not strict:
        weak.insert(0, "'unsafe-inline'")
    return weak


@register(Tags.security, deploy=True)
def check_weak_content_security_policy(app_configs, **kwargs):
    weak = weak_csp_sources(getattr(settings, "SECURE_CSP", {}))
    if not weak:
        return []
    return [
        Warning(
            f"SECURE_CSP allows scripts from {', '.join(weak)}.",
            hint="These let an injected script run, which is what the policy is for stopping. Use "
            "CSP.NONCE or hashes in script-src; trial the change with SECURE_CSP_REPORT_ONLY and "
            "nai_security.views.csp_report.",
            id="nai_security.W012",
        )
    ]
