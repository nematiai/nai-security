"""Deployment checks for the URL surface and the response/host configuration.

Response headers, Host and CORS (W004-W006) live in checks_headers, the perimeter's own
settings (W007, W008, W028) in checks_perimeter, published files (W009) in checks_files, the CSP
header (W010) in checks_csp, JWT signing (W011) in checks_jwt and Django settings its own checks
skip (W023-W026) in checks_settings; all are re-exported here
so nai_security.checks stays the single import surface.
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
from .checks_headers import (  # noqa: F401
    check_allowed_hosts_wildcard,
    check_cors_configuration,
    check_fingerprint_headers,
)
from .checks_jwt import check_quantum_vulnerable_jwt  # noqa: F401
from .checks_perimeter import (  # noqa: F401
    check_access_dependency,
    check_geoip_database,
    check_trusted_proxy_depth,
)
from .checks_scrapers import check_scraper_rules  # noqa: F401
from .checks_settings import (  # noqa: F401
    check_csrf_trusted_origins,
    check_forwarded_host,
    check_password_hasher,
    check_password_validators,
    check_proxy_ssl_header,
    check_samesite_cookies,
    check_upload_limits,
)
from .checks_signup import (  # noqa: F401
    check_account_hooks,
    check_captcha_secret,
    check_mx_dependency,
    check_notification_channel,
)
from .checks_sql import check_hand_built_sql  # noqa: F401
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
