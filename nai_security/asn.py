"""Autonomous-system lookups from MaxMind GeoLite2-ASN, to tell cloud hosting from residential traffic."""

import logging

from django.conf import settings

from .cache import cache, geoip_cache_seconds

logger = logging.getLogger(__name__)

_reader = None
_load_failed = False


def asn_db_path() -> str:
    """The GeoLite2-ASN .mmdb; empty turns hosting checks off."""
    return settings.NAI_SECURITY_GEOIP_ASN_PATH


def _get_reader():
    global _reader, _load_failed
    if _reader is None and not _load_failed:
        try:
            import geoip2.database

            _reader = geoip2.database.Reader(asn_db_path())
        except Exception:  # noqa: BLE001 — a missing or corrupt database must not take requests down
            logger.warning("GeoLite2-ASN database unavailable at %s; hosting checks are off", asn_db_path())
            _load_failed = True
    return _reader


def get_asn(ip_address: str) -> int | None:
    cache_key = f"geoip_asn:{ip_address}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached or None
    reader = _get_reader()
    if reader is None:
        return None
    try:
        asn = reader.asn(ip_address).autonomous_system_number or 0
    except Exception:  # noqa: BLE001 — AddressNotFoundError, a private address, a wrong-type database
        asn = 0
    cache.set(cache_key, asn, geoip_cache_seconds())
    return asn or None


def hosting_asns() -> frozenset[int]:
    return frozenset(int(a) for a in settings.NAI_SECURITY_HOSTING_ASNS)


def is_hosting_ip(ip_address: str) -> bool:
    asn = get_asn(ip_address)
    return asn is not None and asn in hosting_asns()
