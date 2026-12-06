"""Signup velocity: limits counted across every IP, globally and per email domain. Bots that rotate
IPs stay under any per-IP limit; their signups still share one clock and, often, one domain."""

import enum
import functools
import logging
import time

from ..alerts import send_alert
from ..cache import cache, distinct, distinct_count, hit, key_digest
from ..models import BlockedDomain, SecurityLog, SecuritySettings
from ..networks import ip_group
from ..utils import _valid_ip
from ..windows import sliding, window_key
from .registrable import private_suffix

logger = logging.getLogger(__name__)

GLOBAL = 'sec_signup:all'


class VelocityDecision(enum.StrEnum):
    ALLOW = 'allow'
    CAPTCHA = 'captcha'
    BLOCK = 'block'


def email_domain(email: str) -> str:
    local, at, domain = str(email).strip().rpartition('@')
    return domain.strip().rstrip('.').lower() if at and local else ''


@functools.lru_cache(maxsize=8)
def _allowlist(text: str) -> frozenset[str]:
    return frozenset(line.strip().lower() for line in text.splitlines() if line.strip())


def allowlist(row) -> frozenset[str]:
    return _allowlist(row.signup_domain_allowlist)


def _log_signup(ip: str | None, action: str, details: str) -> None:
    canonical = _valid_ip(ip)
    if canonical:
        SecurityLog.log_event(ip_address=canonical, action=action, path='signup', details=details)


def _scopes(row, email: str) -> tuple[str, bool, list[tuple[str, str, int, int]]]:
    """The registrable domain, whether the Public Suffix List confirmed it, and (scope, cache base, limit,
    period seconds) per limit that applies. A domain is exempt when it or its registrable domain is allowlisted."""
    domain = email_domain(email)
    confirmed = private_suffix(domain)
    key = confirmed or domain
    scopes = []
    if row.signup_global_limit:
        scopes.append(('global', GLOBAL, row.signup_global_limit, row.signup_global_window_minutes * 60))
    if row.signup_domain_limit and key and not {domain, key} & allowlist(row):
        base = f"sec_signup:dom:{key_digest(key)}"
        scopes.append(('domain', base, row.signup_domain_limit, row.signup_domain_window_minutes * 60))
    return key, confirmed is not None, scopes


def record_signup_attempt(email: str, ip: str | None, success: bool) -> None:
    """Count one signup toward every limit. Call it for every attempt, including ones your own
    checks refused: a wave the blocklist stops is still a wave. Never raises."""
    try:
        row = SecuritySettings.get_settings()
        if not row.signup_velocity_enabled:
            return
        now, canonical = time.time(), _valid_ip(ip)
        scopes = _scopes(row, email)[2]
        member = key_digest(ip_group(canonical)) if canonical and scopes else None
        for _, base, _, period in scopes:
            hit(window_key(base, period, now), period * 2)
            if member:
                distinct(window_key(f"{base}:ips", period, now), member, period)
            if success:
                hit(window_key(f"{base}:ok", period, now), period)
    except Exception:
        logger.exception("Signup velocity record failed")


def check_signup_velocity(email: str, ip: str | None) -> VelocityDecision:
    """ALLOW, or the configured action while a limit is reached. Reads the counters only; call
    record_signup_attempt after the attempt. Fails open: a broken cache must not stop signups."""
    try:
        row = SecuritySettings.get_settings()
        if not row.signup_velocity_enabled:
            return VelocityDecision.ALLOW
        key, wide, scopes = _scopes(row, email)
        now = time.time()
        keys = [window_key(base, period, now, offset) for _, base, _, period in scopes for offset in (0, -1)]
        counts = cache.get_many(keys) if keys else {}
        tripped = []
        for scope, base, limit, period in scopes:
            current, previous = (counts.get(window_key(base, period, now, offset)) or 0 for offset in (0, -1))
            count = sliding(base, period, current, now, previous)
            if count >= limit:
                tripped.append((scope, base, limit, period, count))
    except Exception:
        logger.exception("Signup velocity check failed; allowing")
        return VelocityDecision.ALLOW
    for trip in tripped:
        _report(row, key, wide, ip, now, *trip)
    if not tripped:
        return VelocityDecision.ALLOW
    return VelocityDecision.BLOCK if row.signup_velocity_action == 'block' else VelocityDecision.CAPTCHA


def _report(row, key, wide, ip, now, scope, base, limit, period, count) -> None:
    """Log every tripped attempt; alert once per window, and again if the domain is auto-blocked later in
    it. Never the address, only its registrable domain."""
    try:
        created = cache.get(window_key(f"{base}:ok", period, now)) or 0
        ips = distinct_count(window_key(f"{base}:ips", period, now))
        details = (f"{scope} signup limit {limit}/{period // 60} min reached: {count:.0f} signups "
                   f"({created} created, {ips} IPs) domain={key or '-'}")  # fmt: skip
        _log_signup(ip, 'SIGNUP_VELOCITY', details)
    except Exception:
        logger.exception("Signup velocity log failed")
        return
    blocked = (
        scope == 'domain'
        and row.signup_auto_block_domain
        and ips >= row.signup_auto_block_min_ips
        and cache.add(window_key(f"{base}:blocked", period, now), 1, period)
        and _block_domain(key, wide, details)
    )
    if cache.add(window_key(f"{base}:tripped", period, now), 1, period) or blocked:
        what = f"{key} and its subdomains" if wide else key
        send_alert("Signup velocity", f"{details}. Auto-blocked {what}" if blocked else details)


def _block_domain(domain: str, wide: bool, details: str) -> bool:
    """True when a new Blocked Domains row was created; an existing row, even an inactive one, is left as is.
    Subdomains only for a PSL-confirmed owner: blocking a public suffix (co.uk) wholesale refuses everyone."""
    defaults = {'domain_type': 'spam', 'include_subdomains': wide, 'is_auto_synced': False, 'reason': details[:1000]}
    try:
        return BlockedDomain.objects.get_or_create(domain=domain, defaults=defaults)[1]
    except Exception:
        logger.exception("Signup velocity domain block failed")
        return False
