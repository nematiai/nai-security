"""Network blocklists from public feeds, behind a guard that refuses a broken or poisoned list."""

import ipaddress
import json
import logging

import requests
from django.conf import settings
from django.db import transaction

from ..cache import cache
from ..models import BlockedNetwork, SecuritySettings, WhitelistedIP
from ..networks import bump_index
from ..proxy import approved_proxies

logger = logging.getLogger(__name__)

SPAMHAUS_URLS = ('https://www.spamhaus.org/drop/drop_v4.json', 'https://www.spamhaus.org/drop/drop_v6.json')
TOR_URL = 'https://check.torproject.org/torbulkexitlist'
MIN_ENTRIES = {'spamhaus': 500, 'tor': 100}


class FeedRejected(ValueError):
    pass


def feed_timeout() -> float:
    return float(settings.NAI_SECURITY_FEED_TIMEOUT)


def _get(url: str) -> str:
    response = requests.get(url, timeout=feed_timeout(), headers={'User-Agent': 'nai-security'})
    response.raise_for_status()
    return response.text


def parse_spamhaus(texts) -> list[str]:
    """Spamhaus DROP JSON is one object per line; the last line is metadata, not a range."""
    return [entry['cidr'] for text in texts for line in text.splitlines() if '"cidr"' in line
            for entry in [json.loads(line)]]  # fmt: skip


def parse_tor(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith('#')]


def validate(source: str, cidrs) -> set[str]:
    """Every range must be public and no broader than a /8 or /16, or the whole feed is refused:
    one private range in a blocklist blocks your own proxies, so a bad entry means a bad list.
    Ranges overlapping an approved proxy or a whitelisted IP are dropped, never blocked."""
    networks = set()
    for cidr in cidrs:
        try:
            net = ipaddress.ip_network(cidr.strip(), strict=False)
        except ValueError as exc:
            raise FeedRejected(f"{source}: unparseable entry {cidr!r}") from exc
        if not net.is_global or net.prefixlen < (8 if net.version == 4 else 16):
            raise FeedRejected(f"{source}: refused, contains {net}")
        networks.add(net)
    if len(networks) < MIN_ENTRIES[source]:
        raise FeedRejected(f"{source}: refused, only {len(networks)} entries")
    keep = [ipaddress.ip_network(ip) for ip in WhitelistedIP.objects.values_list('ip_address', flat=True)]
    keep += list(approved_proxies())
    return {str(n) for n in networks if not any(n.version == k.version and n.overlaps(k) for k in keep)}


def replace_source(source: str, cidrs: set[str]) -> dict:
    with transaction.atomic():
        existing = set(BlockedNetwork.objects.filter(source=source).values_list('cidr', flat=True))
        removed = BlockedNetwork.objects.filter(source=source, cidr__in=existing - cidrs).delete()[0]
        BlockedNetwork.objects.bulk_create(
            [BlockedNetwork(cidr=c, source=source, reason=f"{source} feed") for c in cidrs - existing],
            ignore_conflicts=True,
        )
    bump_index('blocked')
    return {'status': 'success', 'total': len(cidrs), 'added': len(cidrs - existing), 'removed': removed}


def sync_feed(source: str, enabled: bool, fetch) -> dict:
    if not enabled:
        removed = BlockedNetwork.objects.filter(source=source).delete()[0]
        if removed:
            bump_index('blocked')
        return {'status': 'disabled', 'removed': removed}
    # Fair use: both feeds change a few times a day at most.
    refetch = int(settings.NAI_SECURITY_FEED_REFETCH_SECONDS)
    if not cache.add(f"sec_feed_fetch:{source}", 1, refetch):
        return {'status': 'too_soon'}
    try:
        return replace_source(source, validate(source, fetch()))
    except (requests.RequestException, ValueError) as exc:
        cache.delete(f"sec_feed_fetch:{source}")
        logger.error("Feed %s not applied, previous list kept: %s", source, exc)
        return {'status': 'error', 'error': str(exc)}


def sync_network_feeds() -> dict:
    row = SecuritySettings.get_settings()
    return {
        'spamhaus': sync_feed('spamhaus', row.sync_spamhaus_drop, lambda: parse_spamhaus(map(_get, SPAMHAUS_URLS))),
        'tor': sync_feed('tor', row.sync_tor_exits, lambda: parse_tor(_get(TOR_URL))),
    }
