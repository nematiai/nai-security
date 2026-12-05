"""IP grouping: the unit an attacker actually controls."""

import ipaddress
import time
import uuid

from django.conf import settings
from django.db.models import Q
from django.utils import timezone


def ipv6_prefix() -> int:
    return int(getattr(settings, 'NAI_SECURITY_IPV6_PREFIX', 64))


def ip_group(ip_address: str) -> str:
    """One IPv4 address, or the IPv6 network around it: a subscriber is handed a whole
    /64 and rotates through it freely, so counting single v6 addresses counts nothing."""
    try:
        address = ipaddress.ip_address(ip_address)
    except ValueError:
        return ip_address
    prefix = ipv6_prefix()
    if address.version == 4 or prefix >= 128:
        return ip_address
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))


class NetworkIndex:
    """CIDR membership in O(distinct prefix lengths): one dict per (version, prefix length)
    keyed by the masked network address, instead of scanning thousands of ranges."""

    def __init__(self, rows=()):
        self._by_len: dict[tuple[int, int], dict[int, set[str]]] = {}
        self.tags: set[str] = set()
        self.valid_until = None
        for cidr, tag, expires_at in rows:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            nets = self._by_len.setdefault((net.version, net.prefixlen), {})
            nets.setdefault(int(net.network_address), set()).add(tag)
            self.tags.add(tag)
            if expires_at and (self.valid_until is None or expires_at < self.valid_until):
                self.valid_until = expires_at

    def __len__(self):
        return sum(len(nets) for nets in self._by_len.values())

    def tags_for(self, ip_address: str) -> set[str]:
        try:
            address = ipaddress.ip_address(ip_address)
        except ValueError:
            return set()
        value, bits = int(address), address.max_prefixlen
        found: set[str] = set()
        for (version, length), nets in self._by_len.items():
            if version == address.version:
                found |= nets.get(value >> (bits - length) << (bits - length), set())
        return found

    def match(self, ip_address: str) -> str | None:
        """One tag for ip_address; 'hard' wins, so a manual block inside an auto one stays unchallengeable."""
        tags = self.tags_for(ip_address)
        return 'hard' if 'hard' in tags else min(tags, default=None)


_memo: dict[str, tuple] = {}
INDEX_MAX_AGE = 300


def bump_index(name: str) -> None:
    """Tell every process its copy of the named index is stale."""
    from .cache import cache

    cache.set(f"sec_index:{name}", uuid.uuid4().hex, None)


def cached_index(name: str, loader) -> NetworkIndex:
    """A per-process index, rebuilt when a writer bumps it, an entry expires, or after INDEX_MAX_AGE."""
    from .cache import cache

    stamp = cache.get(f"sec_index:{name}")
    entry = _memo.get(name)
    now = time.monotonic()
    if entry and entry[0] == stamp and now - entry[1] < INDEX_MAX_AGE:
        index = entry[2]
        if index.valid_until is None or timezone.now() < index.valid_until:
            return index
    index = NetworkIndex(loader())
    _memo[name] = (stamp, now, index)
    return index


def _live_networks():
    from .models import BlockedNetwork, SecuritySettings

    row = SecuritySettings.get_settings()
    off = [source for source, on in (('spamhaus', row.sync_spamhaus_drop), ('tor', row.sync_tor_exits)) if not on]
    live = Q(expires_at__isnull=True) | Q(expires_at__gt=timezone.now())
    rows = BlockedNetwork.objects.filter(live, is_active=True).exclude(source__in=off)
    for cidr, auto, expires_at in rows.values_list('cidr', 'is_auto_blocked', 'expires_at'):
        yield cidr, 'auto' if auto else 'hard', expires_at


def blocked_network(ip_address: str) -> str | None:
    """'auto' or 'hard' when an active BlockedNetwork holds ip_address, else None."""
    return cached_index('blocked', _live_networks).match(ip_address)


def _crawler_ranges():
    from .models import CrawlerRange

    for crawler, cidr in CrawlerRange.objects.values_list('crawler', 'cidr'):
        yield cidr, crawler, None


def crawler_index() -> NetworkIndex:
    return cached_index('crawlers', _crawler_ranges)


def crawler_for_ip(ip_address: str) -> str | None:
    """The verified crawler whose published ranges hold ip_address."""
    return crawler_index().match(ip_address)
