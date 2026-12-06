import ipaddress
import logging
import os

from django.conf import settings
from django.db.models import Q
from django.utils import timezone

from .cache import cache, geoip_cache_seconds
from .proxy import is_approved_proxy
from .user_agent import parse_user_agent  # noqa: F401

logger = logging.getLogger(__name__)

LOOPBACK_ADDRESSES = ('127.0.0.1', 'localhost', '::1')
FORWARDED_HEADERS = ('HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'HTTP_FORWARDED')

_geoip_reader = None
_geoip_load_failed = False


def get_geoip_reader():
    """Get or create GeoIP2 reader instance."""
    global _geoip_reader, _geoip_load_failed

    if _geoip_reader is not None:
        return _geoip_reader
    if _geoip_load_failed:
        return None

    try:
        import geoip2.database

        geoip_path = resolve_geoip_db_path(settings.GEOIP_PATH)

        if not geoip_path:
            logger.warning("GEOIP_PATH is empty; country lookups are off")
        else:
            _geoip_reader = geoip2.database.Reader(geoip_path)
            logger.info(f"GeoIP database loaded from {geoip_path}")
            return _geoip_reader
    except FileNotFoundError:
        logger.error(f"GeoIP database not found at {geoip_path}")
    except Exception:
        logger.exception("Failed to load GeoIP database")

    # A missing database stays missing for the life of the process; retrying per
    # request re-entered the load path and re-logged the failure at request rate.
    _geoip_load_failed = True
    return None


def get_country_from_ip(ip_address: str) -> str | None:
    """Get country code from IP address."""
    if not ip_address or ip_address in LOOPBACK_ADDRESSES:
        return None

    cache_key = f"geoip_country:{ip_address}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached if cached != '__NONE__' else None

    reader = get_geoip_reader()
    if reader is None:
        return None

    ttl = geoip_cache_seconds()
    try:
        response = reader.country(ip_address)
        country_code = response.country.iso_code
        cache.set(cache_key, country_code or '__NONE__', ttl)
        return country_code
    except Exception as e:  # noqa: BLE001
        logger.debug(f"Could not determine country for IP {ip_address}: {e}")
        cache.set(cache_key, '__NONE__', ttl)
        return None


def resolve_geoip_db_path(path: str | None) -> str | None:
    """Return the .mmdb file path. Django's GEOIP_PATH may be a directory."""
    if not path:
        return None
    if os.path.isdir(path):
        return os.path.join(path, 'GeoLite2-Country.mmdb')
    return path


def _valid_ip(value: str | None) -> str | None:
    """Canonical form of value, or None if it is not an IP address.

    Callers pass it to GenericIPAddressField queries and cache keys. ::ffff:1.2.3.4
    (gunicorn on [::]) must match a row written 1.2.3.4; a scoped fe80::1%eth0 must
    not reach the field at all, which raises DataError on it.
    """
    if not value:
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if getattr(ip, 'scope_id', None):
        return None
    return str(getattr(ip, 'ipv4_mapped', None) or ip)


def trusted_proxy_depth() -> int:
    """Proxies in front of this app, from NAI_SECURITY_TRUST_PROXY_HEADERS.

    0 = forwarded headers untrusted. A bogus value yields 0 rather than raising:
    trusting nothing is the safe direction and a request-path exception is a 500 on
    every request. nai_security.W007 reports the misconfiguration at deploy time.
    """
    value = settings.NAI_SECURITY_TRUST_PROXY_HEADERS
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, int):
        return max(value, 0)
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return 0


def get_client_ip(request) -> str:
    """The client IP: forwarded headers count only from an approved proxy, since a
    chain reaching the app from any other peer is attacker-written end to end.
    Within one, the client sits trusted_proxy_depth() hops from the RIGHT, because
    each proxy appends the peer it heard from; a shorter chain falls back to
    REMOTE_ADDR, never X-Real-IP, which the client also controls verbatim.
    """
    remote = _valid_ip(request.META.get('REMOTE_ADDR')) or '127.0.0.1'
    depth = trusted_proxy_depth()
    if not depth or not is_approved_proxy(remote):
        return remote

    hops = [h.strip() for h in request.META.get('HTTP_X_FORWARDED_FOR', '').split(',') if h.strip()]
    if len(hops) >= depth:
        return _valid_ip(hops[-depth]) or remote
    return remote


def is_local_request(request) -> bool:
    """True only for a loopback peer that no proxy forwarded.

    nginx to gunicorn on 127.0.0.1 — or a unix socket, where REMOTE_ADDR is empty —
    resolves every client to loopback, which turned the whole perimeter off.
    """
    if any(request.META.get(h) for h in FORWARDED_HEADERS):
        return False
    if not _valid_ip(request.META.get('REMOTE_ADDR')):
        return False
    return get_client_ip(request) in LOOPBACK_ADDRESSES


def unexpired() -> Q:
    return Q(expires_at__isnull=True) | Q(expires_at__gt=timezone.now())


def clear_security_cache():
    """Clear all security-related cache entries."""
    cache.delete('security_settings')
    logger.info("Security cache cleared")
