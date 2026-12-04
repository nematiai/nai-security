"""Which peers are allowed to set X-Forwarded-For.

A hop count is not a trust decision. If the app can be reached directly — a cloud
load balancer with an open origin, an exposed port, or simply a count larger than
the real chain — the whole forwarded chain is client-supplied, so counting from
the right lands on a value the attacker wrote. Forwarded headers are therefore
honoured only when REMOTE_ADDR, the one address a client cannot set, belongs to
an approved proxy network.
"""

import ipaddress
import logging
from functools import lru_cache

from django.conf import settings

logger = logging.getLogger(__name__)

# The topology this package documents: nginx or gunicorn on loopback, or a proxy
# inside the private network. A proxy on a public address (a cloud LB, a CDN) is
# exactly the case where the app is reachable directly too, so it must be named.
DEFAULT_APPROVED_PROXIES = (
    '127.0.0.0/8',
    '::1/128',
    '10.0.0.0/8',
    '172.16.0.0/12',
    '192.168.0.0/16',
    'fc00::/7',
)


@lru_cache(maxsize=8)
def _networks(entries: tuple[str, ...]) -> tuple:
    parsed = []
    for entry in entries:
        try:
            parsed.append(ipaddress.ip_network(str(entry).strip(), strict=False))
        except ValueError:
            logger.error("NAI_SECURITY_APPROVED_PROXIES: %r is not an IP address or CIDR", entry)
    return tuple(parsed)


def configured_proxies() -> tuple | None:
    """Networks from NAI_SECURITY_APPROVED_PROXIES, or None when it is unset.

    A set-but-unparseable value returns (), approving nothing rather than quietly
    reverting to the defaults the operator was overriding. W007 reports both.
    """
    configured = getattr(settings, 'NAI_SECURITY_APPROVED_PROXIES', None)
    if not configured:
        return None
    if isinstance(configured, str):
        configured = [configured]
    return _networks(tuple(configured))


def approved_proxies() -> tuple:
    """The networks whose forwarded headers count: the setting, else the defaults."""
    nets = configured_proxies()
    return _networks(DEFAULT_APPROVED_PROXIES) if nets is None else nets


def is_approved_proxy(ip_address: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_address)
    except ValueError:
        return False
    return any(addr in net for net in approved_proxies())
