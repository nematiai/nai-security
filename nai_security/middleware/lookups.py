import logging

from django.conf import settings as django_settings
from django.core.exceptions import ImproperlyConfigured
from django.utils import timezone

from ..block_counts import increment_ua_block_count
from ..cache import cache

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


def _whitelist_cache_seconds() -> int:
    return int(django_settings.NAI_SECURITY_WHITELIST_CACHE_SECONDS)


def get_user_exemption(user_id):
    """Exemption type ('all', 'ip_block', 'rate_limit') for a whitelisted user,
    or None. Single DB query, cached for NAI_SECURITY_WHITELIST_CACHE_SECONDS."""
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

        ttl = _whitelist_cache_seconds()
        if whitelist is None or (whitelist.expires_at and whitelist.expires_at < timezone.now()):
            cache.set(cache_key, '_none_', ttl)
            return None

        # Same as the block cache: a HIT skips the expires_at re-check, so the entry
        # must not outlive the exemption it caches.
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
    cache.set(cache_key, result, _whitelist_cache_seconds())
    return result


def is_user_agent_blocked(user_agent: str) -> bool:
    if not user_agent:
        return False

    from ..models import BlockedUserAgent

    blocked, pattern = BlockedUserAgent.is_user_agent_blocked(user_agent)

    if blocked and pattern:
        increment_ua_block_count(pattern.pk)

    return blocked
