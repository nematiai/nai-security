"""Aligned cache windows with a sliding estimate: this window's count plus the share of the previous
window still inside the period, so a burst that straddles a boundary is not split in two."""

from .cache import cache


def window_key(base: str, period: int, now: float, offset: int = 0) -> str:
    return f"{base}:{int(now // period) + offset}"


def sliding(base: str, period: int, current: float, now: float, previous: float | None = None) -> float:
    if previous is None:
        previous = cache.get(window_key(base, period, now, -1)) or 0
    return current + previous * (1 - (now % period) / period)
