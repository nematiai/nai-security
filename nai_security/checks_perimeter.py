"""Deployment checks for the perimeter's own configuration."""

import os

from django.conf import settings
from django.core.checks import Tags, Warning, register


@register(Tags.security, deploy=True)
def check_trusted_proxy_depth(app_configs, **kwargs):
    from .proxy import approved_proxies
    from .utils import trusted_proxy_depth

    if not trusted_proxy_depth():
        configured = settings.NAI_SECURITY_TRUST_PROXY_HEADERS
        why = f"is {configured!r}" + (", not a proxy count" if configured else "")
        return [
            Warning(
                f"NAI_SECURITY_TRUST_PROXY_HEADERS {why}, so every client IP is REMOTE_ADDR.",
                hint="Behind a reverse proxy REMOTE_ADDR is the proxy — usually 127.0.0.1 — so "
                "every request resolves to one address, IP blocks and whitelists apply to "
                "the proxy instead of the client, and a loopback proxy makes every request "
                "look local. Set it to the number of proxies; a bogus value resolves to 0 "
                "rather than raising, which would be a 500 on every request.",
                id="nai_security.W007",
            )
        ]
    if approved_proxies():
        return []
    return [
        Warning(
            "NAI_SECURITY_TRUST_PROXY_HEADERS is set but NAI_SECURITY_APPROVED_PROXIES names no proxy network.",
            hint="Forwarded headers are honoured only from a peer inside NAI_SECURITY_APPROVED_PROXIES, so "
            "every client resolves to its proxy. List the proxy's CIDRs: loopback and the private ranges "
            "for nginx or gunicorn on the same host or network, the provider's ranges for a cloud load "
            "balancer or CDN. An app reachable directly must never take a forwarded chain from an "
            "unlisted peer.",
            id="nai_security.W007",
        )
    ]


@register(Tags.security, deploy=True)
def check_access_dependency(app_configs, **kwargs):
    from .checks_signup import _settings_row

    row = _settings_row()
    if not row or not row.private_paths:
        return []
    try:
        import cryptography  # noqa: F401
        import jwt  # noqa: F401
    except ImportError:
        return [
            Warning(
                "private_paths is set but PyJWT or cryptography is not installed.",
                hint="No Cloudflare Access token can be checked, so every private page answers 503. "
                "Install nai-security[access].",
                id="nai_security.W028",
            )
        ]
    return []


@register(Tags.security, deploy=True)
def check_geoip_database(app_configs, **kwargs):
    from .checks_signup import _settings_row
    from .utils import resolve_geoip_db_path

    path = resolve_geoip_db_path(settings.GEOIP_PATH)
    if path and os.access(path, os.R_OK):
        return []
    row = _settings_row()
    if not row or not (row.country_blocking_enabled or row.country_whitelist_mode):
        return []
    return [
        Warning(
            "Country rules are enabled but the GeoIP database is unreadable"
            + (f" at {path}." if path else " (GEOIP_PATH is empty)."),
            hint="Every lookup returns no country, so both modes deny every request: "
            "whitelist mode can prove nothing allowed, and blocklist mode fails "
            "closed while any BlockedCountry row exists. Run "
            "'manage.py download_geoip', or turn the country rules off.",
            id="nai_security.W008",
        )
    ]
