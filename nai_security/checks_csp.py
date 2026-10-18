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
