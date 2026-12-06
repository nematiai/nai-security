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


@lru_cache(maxsize=8)
def _networks(entries: tuple[str, ...]) -> tuple:
    parsed = []
    for entry in entries:
        try:
            parsed.append(ipaddress.ip_network(str(entry).strip(), strict=False))
        except ValueError:
            logger.error("NAI_SECURITY_APPROVED_PROXIES: %r is not an IP address or CIDR", entry)
    return tuple(parsed)


def approved_proxies() -> tuple:
    """The networks whose forwarded headers count, from NAI_SECURITY_APPROVED_PROXIES; a bare string is
    one entry. An unparseable entry approves nothing, and W007 reports a list that approves no network."""
    configured = settings.NAI_SECURITY_APPROVED_PROXIES
    return _networks(tuple([configured] if isinstance(configured, str) else configured))


def is_approved_proxy(ip_address: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_address)
    except ValueError:
        return False
    return any(addr in net for net in approved_proxies())
