"""Deployment checks for the perimeter's own configuration."""

import os

from django.conf import settings
from django.core.checks import Tags, Warning, register
from django.db import DatabaseError


@register(Tags.security, deploy=True)
def check_trusted_proxy_depth(app_configs, **kwargs):
    from .proxy import configured_proxies
    from .utils import trusted_proxy_depth

    if not trusted_proxy_depth():
        configured = getattr(settings, "NAI_SECURITY_TRUST_PROXY_HEADERS", False)
        why = f"is {configured!r}, not a proxy count" if configured else "is unset"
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
    if configured_proxies():
        return []
    return [
        Warning(
            "NAI_SECURITY_TRUST_PROXY_HEADERS is set but NAI_SECURITY_APPROVED_PROXIES names no proxy network.",
            hint="Forwarded headers are honoured only from a loopback or private-range peer, "
            "which covers nginx or gunicorn on the same host or network. A proxy on a "
            "public address — a cloud load balancer, a CDN — is not approved by default, "
            "so every client behind it resolves to the proxy. List its CIDRs in "
            "NAI_SECURITY_APPROVED_PROXIES; an app reachable directly must never take a "
            "forwarded chain from an unlisted peer.",
            id="nai_security.W007",
        )
    ]


@register(Tags.security, deploy=True)
def check_geoip_database(app_configs, **kwargs):
    from .models import SecuritySettings
    from .utils import resolve_geoip_db_path

    path = resolve_geoip_db_path(getattr(settings, "GEOIP_PATH", None))
    if path and os.access(path, os.R_OK):
        return []
    try:
        row = SecuritySettings.get_settings()
    except DatabaseError:
        return []
    if not (row.country_blocking_enabled or row.country_whitelist_mode):
        return []
    return [
        Warning(
            "Country rules are enabled but the GeoIP database is unreadable"
            + (f" at {path}." if path else " (GEOIP_PATH is unset)."),
            hint="Every lookup returns no country, so both modes deny every request: "
            "whitelist mode can prove nothing allowed, and blocklist mode fails "
            "closed while any BlockedCountry row exists. Run "
            "'manage.py download_geoip', or turn the country rules off.",
            id="nai_security.W008",
        )
    ]
