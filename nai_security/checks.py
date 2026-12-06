"""Deployment checks for the URL surface and the response/host configuration.

The perimeter's own settings (W007, W008) live in checks_perimeter, published files (W009)
in checks_files, the CSP header (W010) in checks_csp and JWT signing (W011) in checks_jwt;
all are re-exported here so nai_security.checks stays the single import surface.
"""

from django.conf import settings
from django.core.checks import Tags, Warning, register
from django.core.exceptions import ImproperlyConfigured
from django.urls import get_resolver
from django.urls.resolvers import RoutePattern, URLPattern, URLResolver

from .checks_csp import check_content_security_policy, check_weak_content_security_policy  # noqa: F401
from .checks_files import check_robots_disclosure  # noqa: F401
from .checks_hardening import (  # noqa: F401
    check_celery_pickle,
    check_custom_500,
    check_legacy_cookie_salt,
    check_security_txt,
    check_staff_mfa,
)
from .checks_jwt import check_quantum_vulnerable_jwt  # noqa: F401
from .checks_perimeter import check_geoip_database, check_trusted_proxy_depth  # noqa: F401
from .checks_signup import (  # noqa: F401
    check_account_hooks,
    check_captcha_secret,
    check_mx_dependency,
    check_notification_channel,
)
from .paths import is_dangerous_path

DEFAULT_ADMIN_ROUTES = ("admin/", "django-admin/")


def _routes(resolver=None, prefix="", literal_only=False):
    resolver = resolver or get_resolver()
    for entry in resolver.url_patterns:
        route = prefix + str(entry.pattern).lstrip("^/")
        if isinstance(entry, URLResolver):
            yield from _routes(entry, route, literal_only)
        elif isinstance(entry, URLPattern):
            if literal_only and not isinstance(entry.pattern, RoutePattern):
                continue
            yield route


def _safe_routes(literal_only=False):
    try:
        return list(_routes(literal_only=literal_only))
    except (ImproperlyConfigured, ImportError, AttributeError):
        return []


@register(Tags.security, deploy=True)
def check_dangerous_routes(app_configs, **kwargs):
    # literal_only: a re_path() pattern is regex source, not a URL. Reading r'^.*$'
    # as the path '/.*$' made every SPA catch-all a "dangerous route".
    hits = sorted({r for r in _safe_routes(literal_only=True) if is_dangerous_path("/" + r)})
    if not hits:
        return []
    return [
        Warning(
            "URL patterns resolve to paths nai-security blocks as scanner targets: " + ", ".join(hits),
            hint="SecurityMiddleware returns 403 for these before the view runs, so they are "
            "unreachable. Remove the routes, or add them to NAI_SECURITY_EXEMPT_PATHS.",
            id="nai_security.W001",
        )
    ]


@register(Tags.security, deploy=True)
def check_admin_route(app_configs, **kwargs):
    hits = [r for r in _safe_routes() if r.startswith(DEFAULT_ADMIN_ROUTES)]
    if not hits:
        return []
    return [
        Warning(
            "The Django admin is mounted at a default, guessable prefix.",
            hint="Scanners probe /admin/ and /django-admin/ first. Mount it at a non-obvious "
            "prefix, or restrict it by IP with WhitelistedIP.",
            id="nai_security.W002",
        )
    ]


@register(Tags.security, deploy=True)
def check_static_serving(app_configs, **kwargs):
    if settings.DEBUG:
        return []
    served = [r for r in _safe_routes() if r.startswith(("static/", "media/"))]
    if not served:
        return []
    return [
        Warning(
            "Django is serving static or media files through the URLconf with DEBUG=False.",
            hint="django.views.static.serve is not hardened for production. Serve these from "
            "nginx or object storage instead.",
            id="nai_security.W003",
        )
    ]


@register(Tags.security, deploy=True)
def check_fingerprint_headers(app_configs, **kwargs):
    installed = any(mw.endswith("ResponseHeaderMiddleware") for mw in getattr(settings, "MIDDLEWARE", []))
    if installed:
        return []
    return [
        Warning(
            "Responses may advertise the stack to scanners.",
            hint="Add 'nai_security.middleware.ResponseHeaderMiddleware' to MIDDLEWARE to strip "
            "Server, X-Powered-By and similar. Headers set by nginx or gunicorn must be "
            "removed at that layer instead.",
            id="nai_security.W004",
        )
    ]


@register(Tags.security, deploy=True)
def check_allowed_hosts_wildcard(app_configs, **kwargs):
    hosts = list(getattr(settings, "ALLOWED_HOSTS", []))
    if "*" not in hosts:
        return []
    return [
        Warning(
            "ALLOWED_HOSTS accepts any Host header ('*').",
            hint="Django's security.W020 only fires on an empty list, so this passes it. An "
            "attacker controls the Host header, which reaches password-reset links, "
            "absolute URLs built with build_absolute_uri(), and cache keys. List the real "
            "hostnames instead.",
            id="nai_security.W005",
        )
    ]


@register(Tags.security, deploy=True)
def check_cors_configuration(app_configs, **kwargs):
    allow_all = getattr(settings, "CORS_ALLOW_ALL_ORIGINS", None)
    if allow_all is None:
        allow_all = getattr(settings, "CORS_ORIGIN_ALLOW_ALL", False)
    wildcard_listed = "*" in list(getattr(settings, "CORS_ALLOWED_ORIGINS", []))
    if not (allow_all or wildcard_listed):
        return []

    if getattr(settings, "CORS_ALLOW_CREDENTIALS", False):
        return [
            Warning(
                "CORS allows every origin AND credentials.",
                hint="Any site can drive authenticated requests as your logged-in users. "
                "Browsers reject the literal pair, so django-cors-headers echoes the "
                "request origin back instead — which is the same thing without the "
                "protection. Set CORS_ALLOWED_ORIGINS to the real origins.",
                id="nai_security.W006",
            )
        ]
    return [
        Warning(
            "CORS allows every origin.",
            hint="Any site can read responses from your API. Replace CORS_ALLOW_ALL_ORIGINS "
            "with an explicit CORS_ALLOWED_ORIGINS list.",
            id="nai_security.W006",
        )
    ]
