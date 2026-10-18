import logging

from django.conf import settings as django_settings
from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from django.db.models import F
from django.utils import timezone

logger = logging.getLogger(__name__)

AUTH_MIDDLEWARE = 'django.contrib.auth.middleware.AuthenticationMiddleware'


def validate_middleware_order(cls):
    """Raise if cls is listed in MIDDLEWARE before AuthenticationMiddleware."""
    middlewares = list(getattr(django_settings, 'MIDDLEWARE', []))
    our_paths = {
        f'{cls.__module__}.{cls.__name__}',
        'nai_security.middleware.SecurityMiddleware',
        'nai_security.middleware.security.SecurityMiddleware',
    }

    our_idx = None
    for idx, mw in enumerate(middlewares):
        if mw in our_paths:
            our_idx = idx
            break

    if our_idx is None:
        return

    if AUTH_MIDDLEWARE not in middlewares:
        raise ImproperlyConfigured(
            "nai_security.middleware.SecurityMiddleware requires "
            "django.contrib.auth.middleware.AuthenticationMiddleware "
            "to be present in MIDDLEWARE settings."
        )

    auth_idx = middlewares.index(AUTH_MIDDLEWARE)
    if our_idx < auth_idx:
        raise ImproperlyConfigured(
            "nai_security.middleware.SecurityMiddleware must be placed "
            "AFTER django.contrib.auth.middleware.AuthenticationMiddleware "
            "in MIDDLEWARE settings. Found SecurityMiddleware at index "
            f"{our_idx}, AuthenticationMiddleware at index {auth_idx}."
        )


def get_user_exemption(user_id):
    """Exemption type ('all', 'ip_block', 'rate_limit') for a whitelisted user,
    or None. Single DB query, cached for 5 minutes."""
    if user_id is None:
        return None

    cache_key = f"sec_user_exempt:{user_id}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached if cached != '_none_' else None

    from ..models import WhitelistedUser

    try:
        whitelist = WhitelistedUser.objects.filter(
            user_id=user_id,
            is_active=True,
        ).first()

        if whitelist is None:
            cache.set(cache_key, '_none_', 300)
            return None

        if whitelist.expires_at and whitelist.expires_at < timezone.now():
            cache.set(cache_key, '_none_', 300)
            return None

        # Same as the block cache: a HIT skips the expires_at re-check, so the entry
        # must not outlive the exemption it caches.
        ttl = 300
        if whitelist.expires_at:
            ttl = min(ttl, int((whitelist.expires_at - timezone.now()).total_seconds()))
        if ttl > 0:
            cache.set(cache_key, whitelist.exemption_type, ttl)
        return whitelist.exemption_type
    except Exception:
        logger.exception("Failed to check user exemption for user_id=%s", user_id)
        return None


def is_ip_whitelisted(ip_address: str) -> bool:
    cache_key = f"sec_whitelist:{ip_address}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    from ..models import WhitelistedIP

    result = WhitelistedIP.is_whitelisted(ip_address)
    cache.set(cache_key, result, 300)
    return result


def is_user_agent_blocked(user_agent: str) -> bool:
    if not user_agent:
        return False

    from ..models import BlockedUserAgent

    blocked, pattern = BlockedUserAgent.is_user_agent_blocked(user_agent)

    if blocked and pattern:
        increment_ua_block_count(pattern.pk)

    return blocked


def increment_block_count(model, pk, cache_key, flush_threshold=100):
    """Batch a row's block_count in cache, flush to DB every flush_threshold hits."""
    try:
        count = cache.incr(cache_key)
    except ValueError:
        cache.set(cache_key, 1, 3600)
        return

    if count >= flush_threshold:
        model.objects.filter(pk=pk).update(block_count=F('block_count') + count)
        cache.delete(cache_key)


def increment_ua_block_count(pattern_pk, flush_threshold=100):
    from ..models import BlockedUserAgent

    increment_block_count(BlockedUserAgent, pattern_pk, f"sec_ua_count:{pattern_pk}", flush_threshold)
