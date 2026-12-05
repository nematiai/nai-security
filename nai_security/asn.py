"""Autonomous-system lookups from MaxMind GeoLite2-ASN, to tell cloud hosting from residential traffic."""

import logging
import os

from django.conf import settings

from .cache import cache

logger = logging.getLogger(__name__)

# Holders checked on RIPEstat 2026-12-05: AWS, Google Cloud, Microsoft/Azure, DigitalOcean, OVH, Hetzner,
# Akamai-Linode, Vultr, Alibaba, Tencent, Oracle, Contabo, Scaleway, Leaseweb, M247, Datacamp, ColoCrossing.
DEFAULT_HOSTING_ASNS = frozenset(
    {16509, 14618, 396982, 8075, 14061, 16276, 24940, 213230, 63949, 20473, 45102, 132203, 31898, 51167, 12876,
     60781, 28753, 9009, 212238, 36352}
)  # fmt: skip

_reader = None
_load_failed = False


def asn_db_path() -> str | None:
    path = getattr(settings, 'NAI_SECURITY_GEOIP_ASN_PATH', None)
    if path:
        return path
    country = getattr(settings, 'GEOIP_PATH', None)
    if not country:
        return None
    folder = country if os.path.isdir(country) else os.path.dirname(country)
    return os.path.join(folder, 'GeoLite2-ASN.mmdb')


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
    cache.set(cache_key, asn, 3600)
    return asn or None


def hosting_asns() -> frozenset[int]:
    configured = getattr(settings, 'NAI_SECURITY_HOSTING_ASNS', None)
    return frozenset(int(a) for a in configured) if configured is not None else DEFAULT_HOSTING_ASNS


def is_hosting_ip(ip_address: str) -> bool:
    asn = get_asn(ip_address)
    return asn is not None and asn in hosting_asns()
