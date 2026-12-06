"""persisted + buffered = the true block_count, less at most one flush interval of hits if a counter's TTL (never
refreshed by incr) runs out. One flush per counter at a time, re-reading it under the guard, so none counts twice."""

from contextlib import suppress

from django.conf import settings
from django.db.models import F

from .cache import cache, hit

UA_KEY = 'sec_ua_count:{}'
RULE_KEY = 'sec_rl_blocks:{}'


def increment_block_count(model, pk, cache_key, flush_threshold=None):
    if flush_threshold is None:
        flush_threshold = int(settings.NAI_SECURITY_BLOCK_COUNT_FLUSH_THRESHOLD)
    count = hit(cache_key, int(settings.NAI_SECURITY_BLOCK_COUNT_TTL))
    interval = int(settings.NAI_SECURITY_BLOCK_COUNT_FLUSH_SECONDS)
    if count == flush_threshold or (count and cache.add(f"{cache_key}:flushed", 1, interval)):
        _flush(model, pk, cache_key, count)


def increment_ua_block_count(pattern_pk, flush_threshold=None):
    from .models import BlockedUserAgent

    increment_block_count(BlockedUserAgent, pattern_pk, UA_KEY.format(pattern_pk), flush_threshold)


def _flush(model, pk, cache_key, seen) -> int:
    """Persist the counter if no other flush holds it; a loser leaves its count for the next flush."""
    guard = f"{cache_key}:flushing"
    if not cache.add(guard, 1, int(settings.NAI_SECURITY_BLOCK_COUNT_LOCK_SECONDS)):
        return 0
    try:
        current = cache.get(cache_key)
        # None: expired since it was read. Persist what was read, never decr: a new hit may have re-created the key.
        count = seen if current is None else current
        if count <= 0:
            return 0
        model.objects.filter(pk=pk).update(block_count=F('block_count') + count)
        if current is not None:
            with suppress(ValueError):
                cache.decr(cache_key, count)
        return count
    finally:
        cache.delete(guard)


def buffered(template: str, pk) -> int:
    return cache.get(template.format(pk)) or 0


def flush_block_counts() -> int:
    from .models import BlockedUserAgent, RateLimitRule

    flushed = 0
    for model, template in ((BlockedUserAgent, UA_KEY), (RateLimitRule, RULE_KEY)):
        keys = {template.format(pk): pk for pk in model.objects.values_list('pk', flat=True)}
        for key, count in cache.get_many(list(keys)).items():
            if count:
                flushed += _flush(model, keys[key], key, count)
    return flushed
