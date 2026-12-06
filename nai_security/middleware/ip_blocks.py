"""IP-block verdicts for SecurityMiddleware: the exact-address row (cached per address), then networks."""

from django.conf import settings as django_settings
from django.http import HttpResponseForbidden
from django.utils import timezone

from .. import challenge
from ..cache import rule_cache_seconds
from ..networks import blocked_network


def _miss_ttl() -> int:
    return int(django_settings.NAI_SECURITY_BLOCK_MISS_CACHE_SECONDS)


def exact_ip_block(cache, ip_address: str) -> str | bool:
    """'auto' or 'hard' for an active exact-address block, else False."""
    cache_key = f"sec_blocked_ip:{ip_address}"
    cached = cache.get(cache_key)
    # 2.3.0 workers cache True; re-read it so a rolling upgrade never lets a blocked address through.
    if cached in (False, 'auto', 'hard'):
        return cached

    from ..models import BlockedIP

    blocked = BlockedIP.objects.filter(ip_address=ip_address, is_active=True).first()
    if blocked is None:
        cache.set(cache_key, False, _miss_ttl())
        return False

    if blocked.expires_at and timezone.now() > blocked.expires_at:
        cache.set(cache_key, False, _miss_ttl())
        return False

    # A cache HIT returns the verdict without re-reading expires_at, so the entry
    # must not outlive the block it caches.
    ttl = rule_cache_seconds()
    if blocked.expires_at:
        ttl = min(ttl, int((blocked.expires_at - timezone.now()).total_seconds()))
    verdict = 'auto' if blocked.is_auto_blocked else 'hard'
    if ttl > 0:
        cache.set(cache_key, verdict, ttl)
    return verdict


def ip_block_response(cache, row, request, ip_address: str):
    """403, or a challenge page for an auto-block, when the address is blocked; None lets it through."""
    verdicts = {exact_ip_block(cache, ip_address), blocked_network(ip_address)}
    verdict = 'hard' if 'hard' in verdicts else 'auto' if 'auto' in verdicts else None
    if not verdict:
        return None
    challenged = verdict == 'auto' and row.challenge_auto_blocks and challenge.configured()
    return challenge.challenge(request, ip_address) if challenged else HttpResponseForbidden("Access denied")
