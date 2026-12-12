"""What counts toward an auto-block, what it targets and how long it lasts."""

import ipaddress
from datetime import timedelta

from ..models import SecurityLog, WhitelistedIP
from ..networks import ip_group


def _never_block(ip_address: str) -> bool:
    # A misconfigured proxy resolves every client to loopback; blocking it blocks everyone.
    try:
        address = ipaddress.ip_address(ip_address)
    except ValueError:
        return True
    return address.is_loopback or address.is_unspecified


def _block_target(ip_address: str) -> str:
    """The IPv6 prefix around ip_address, unless a whitelisted address lives inside it."""
    target = ip_group(ip_address)
    if target == ip_address:
        return ip_address
    network = ipaddress.ip_network(target)
    whitelisted = WhitelistedIP.objects.filter(is_active=True).values_list('ip_address', flat=True)
    if any(ipaddress.ip_address(ip) in network for ip in whitelisted if ':' in ip):
        return ip_address
    return target


def _offenses(row, settings, now) -> int:
    """This block's offence number; it resets once the last block ended longer ago than the cap."""
    if row is None or not row.offense_count:
        return 1
    ended = row.expires_at or row.updated_at
    if now - ended > timedelta(hours=settings.auto_block_max_duration_hours):
        return 1
    return row.offense_count + 1


def _duration_hours(settings, offenses: int) -> int:
    hours = settings.auto_block_ip_duration_hours
    if not hours:
        return 0
    cap = max(hours, settings.auto_block_max_duration_hours)
    return min(hours * settings.auto_block_escalation_factor ** (offenses - 1), cap)


NOT_OFFENCES = (
    'CSP_VIOLATION',
    'CHALLENGE_PASSED',
    'PWNED_PASSWORD',
    'HONEYPOT_CROSS_SITE',
    'ACCOUNT_FLAGGED',
    'ACCOUNT_AUTO_LOCKED',
    'AUTO_RESPONSE_TRIPPED',
    'SIGNUP_VELOCITY',
    'AGENTIC_CROSS_SITE',
    'ROTATING_PROBE',
    'PRIVATE_PATH_CROSS_SITE',
    # A broken Transform Rule makes every visitor look like a bypass; blocking them all would outlive the fix.
    'ORIGIN_BYPASS',
)


def _offences():
    """Events that count toward auto-blocks: never ones a third-party page, a victim's own login or an
    IP-independent limit (signup velocity logs every IP while it is tripped) can write."""
    return SecurityLog.objects.exclude(action__in=NOT_OFFENCES)
