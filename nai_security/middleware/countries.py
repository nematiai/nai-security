"""Country verdicts for SecurityMiddleware, cached for 5 minutes."""

from ..cache import cache


def is_country_blocked(country_code: str) -> bool:
    cache_key = f"sec_blocked_country:{country_code}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    from ..models import BlockedCountry

    result = BlockedCountry.objects.filter(code=country_code, is_active=True).exists()
    cache.set(cache_key, result, 300)
    return result


def any_country_blocked() -> bool:
    cache_key = "sec_blocked_country:__any__"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    from ..models import BlockedCountry

    result = BlockedCountry.objects.filter(is_active=True).exists()
    cache.set(cache_key, result, 300)
    return result


def is_country_allowed(country_code: str) -> bool:
    from ..models import AllowedCountry

    return AllowedCountry.is_country_allowed(country_code)
