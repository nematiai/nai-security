"""AI crawler User-Agents (ai-robots-txt, MIT) and the published IP ranges of verifiable crawlers."""

import ipaddress
import logging

import requests
from django.db import transaction

from ..cache import cache
from ..crawlers import VERIFIED_CRAWLERS
from ..models import BlockedUserAgent, CrawlerRange, SecuritySettings
from ..models.blocked_user_agent import UA_PATTERN_CACHE_KEY
from ..networks import bump_index
from .feeds import feed_timeout

logger = logging.getLogger(__name__)

AI_ROBOTS_URL = 'https://raw.githubusercontent.com/ai-robots-txt/ai.robots.txt/main/robots.json'
AI_CATEGORIES = ('ai_training', 'ai_search', 'ai_assistant')
MIN_AI_ENTRIES = 50


def classify(function: str) -> str:
    """The list's `function` field is free text; search beats agent beats everything-else-is-training."""
    text = function.lower()
    if 'search' in text:
        return 'ai_search'
    if any(word in text for word in ('assistant', 'agent', 'user', 'fetch')):
        return 'ai_assistant'
    return 'ai_training'


def apply_ai_policy(row) -> int:
    """Switch the synced AI rows on or off per purpose; rows an operator added are never touched."""
    policy = {'ai_training': row.block_ai_training, 'ai_search': row.block_ai_search,
              'ai_assistant': row.block_ai_assistants}  # fmt: skip
    changed = sum(
        BlockedUserAgent.objects.filter(is_auto_synced=True, category=category)
        .exclude(is_active=on)
        .update(is_active=on)
        for category, on in policy.items()
    )
    cache.delete(UA_PATTERN_CACHE_KEY)
    return changed


def sync_ai_crawlers() -> dict:
    row = SecuritySettings.get_settings()
    if not row.sync_ai_crawlers:
        return {'status': 'disabled'}
    try:
        response = requests.get(AI_ROBOTS_URL, timeout=feed_timeout())
        response.raise_for_status()
        listed = {name: classify(str(info.get('function', ''))) for name, info in response.json().items()
                  if not name.startswith('__') and len(name) >= 4}  # fmt: skip
    except (requests.RequestException, ValueError, AttributeError) as exc:
        logger.error("AI crawler list not applied: %s", exc)
        return {'status': 'error', 'error': str(exc)}
    if len(listed) < MIN_AI_ENTRIES:
        return {'status': 'error', 'error': f"refused, only {len(listed)} entries"}
    with transaction.atomic():
        ours = BlockedUserAgent.objects.filter(is_auto_synced=True, category__in=AI_CATEGORIES)
        removed = ours.exclude(pattern__in=listed).delete()[0]
        taken = set(BlockedUserAgent.objects.values_list('pattern', flat=True))
        synced = BlockedUserAgent.objects.filter(is_auto_synced=True)
        for category in AI_CATEGORIES:
            names = [p for p, c in listed.items() if c == category]
            synced.filter(pattern__in=names).exclude(category=category).update(category=category)
        new = [BlockedUserAgent(pattern=p, block_type='contains', category=c, description='ai-robots-txt',
                                is_auto_synced=True) for p, c in listed.items() if p not in taken]  # fmt: skip
        BlockedUserAgent.objects.bulk_create(new, ignore_conflicts=True)
    apply_ai_policy(row)
    return {'status': 'success', 'total': len(listed), 'added': len(new), 'removed': removed}


def _prefixes(payload) -> set[str]:
    nets = set()
    for entry in payload.get('prefixes', []):
        cidr = entry.get('ipv4Prefix') or entry.get('ipv6Prefix')
        net = ipaddress.ip_network(cidr, strict=False)
        if not net.is_global or net.prefixlen < (8 if net.version == 4 else 16):
            raise ValueError(f"refused range {net}")
        nets.add(str(net))
    if not nets:
        raise ValueError("no ranges")
    return nets


def sync_crawler_ranges() -> dict:
    if not SecuritySettings.get_settings().verify_crawlers:
        return {'status': 'disabled'}
    results: dict[str, int | str] = {}
    for crawler, (url, _) in VERIFIED_CRAWLERS.items():
        try:
            response = requests.get(url, timeout=feed_timeout())
            response.raise_for_status()
            nets = _prefixes(response.json())
        except (requests.RequestException, ValueError, TypeError, AttributeError) as exc:
            logger.error("Crawler ranges for %s not applied, previous list kept: %s", crawler, exc)
            results[crawler] = 'error'
            continue
        with transaction.atomic():
            CrawlerRange.objects.filter(crawler=crawler).exclude(cidr__in=nets).delete()
            CrawlerRange.objects.bulk_create(
                [CrawlerRange(crawler=crawler, cidr=c) for c in nets], ignore_conflicts=True
            )
        results[crawler] = len(nets)
    bump_index('crawlers')
    return results
