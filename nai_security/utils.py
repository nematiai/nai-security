import logging
import os

from django.conf import settings
from django.db.models import Q
from django.utils import timezone

from .cache import cache, geoip_cache_seconds
from .client_ip import (  # noqa: F401  re-exported: callers import these from nai_security.utils
    FORWARDED_HEADERS,
    LOOPBACK_ADDRESSES,
    _valid_ip,
    get_client_ip,
    is_local_request,
    trusted_proxy_depth,
)
from .proxy import is_approved_proxy  # noqa: F401
from .user_agent import parse_user_agent  # noqa: F401

logger = logging.getLogger(__name__)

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


def unexpired() -> Q:
    return Q(expires_at__isnull=True) | Q(expires_at__gt=timezone.now())


def clear_security_cache():
    """Clear all security-related cache entries."""
    cache.delete('security_settings')
    logger.info("Security cache cleared")
