"""The Django cache, failing soft: an unreachable cache host reads as a miss, never a 500."""

import logging

from django.core import cache as django_cache

logger = logging.getLogger(__name__)

_FALLBACK = {'add': False, 'incr': 0, 'get_many': {}, 'has_key': False}


class SoftCache:
    """Every call the package makes goes through here. A miss falls back to the
    database, a lost counter fails open, and a lost write costs one extra query."""

    def __getattr__(self, name):
        method = getattr(django_cache.cache, name)

        def call(*args, **kwargs):
            try:
                return method(*args, **kwargs)
            except ValueError:
                raise
            except Exception:
                logger.warning("nai_security: cache %s failed, treated as a miss", name, exc_info=True)
                return _FALLBACK.get(name, kwargs.get('default'))

        return call


cache = SoftCache()


def hit(key: str, ttl: int) -> int:
    """Count one event in a ttl-second window. add-then-incr is atomic on every shared
    backend; a read-modify-write lost counts under concurrency. 0 = cache down."""
    if cache.add(key, 1, ttl):
        return 1
    try:
        return cache.incr(key)
    except ValueError:
        return 1 if cache.add(key, 1, ttl) else 0


def distinct(scope: str, member: str, ttl: int) -> int:
    """How many different members scope saw in the window; member must be short and opaque."""
    if cache.add(f"{scope}:{member}", 1, ttl):
        return hit(f"{scope}:n", ttl)
    return cache.get(f"{scope}:n") or 0
