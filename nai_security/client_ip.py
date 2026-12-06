"""The client address behind approved proxies, and whether a request is local."""

import ipaddress

from django.conf import settings

from .proxy import is_approved_proxy

LOOPBACK_ADDRESSES = ('127.0.0.1', 'localhost', '::1')
FORWARDED_HEADERS = ('HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'HTTP_FORWARDED')


def _valid_ip(value: str | None) -> str | None:
    """Canonical form of value, or None if it is not an IP address.

    Callers pass it to GenericIPAddressField queries and cache keys. ::ffff:1.2.3.4
    (gunicorn on [::]) must match a row written 1.2.3.4; a scoped fe80::1%eth0 must
    not reach the field at all, which raises DataError on it.
    """
    if not value:
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if getattr(ip, 'scope_id', None):
        return None
    return str(getattr(ip, 'ipv4_mapped', None) or ip)


def trusted_proxy_depth() -> int:
    """Proxies in front of this app, from NAI_SECURITY_TRUST_PROXY_HEADERS.

    0 = forwarded headers untrusted. A bogus value yields 0 rather than raising:
    trusting nothing is the safe direction and a request-path exception is a 500 on
    every request. nai_security.W007 reports the misconfiguration at deploy time.
    """
    value = settings.NAI_SECURITY_TRUST_PROXY_HEADERS
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, int):
        return max(value, 0)
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return 0


def get_client_ip(request) -> str:
    """The client IP: forwarded headers count only from an approved proxy, since a
    chain reaching the app from any other peer is attacker-written end to end.
    Within one, the client sits trusted_proxy_depth() hops from the RIGHT, because
    each proxy appends the peer it heard from; a shorter chain falls back to
    REMOTE_ADDR, never X-Real-IP, which the client also controls verbatim.
    """
    remote = _valid_ip(request.META.get('REMOTE_ADDR')) or '127.0.0.1'
    depth = trusted_proxy_depth()
    if not depth or not is_approved_proxy(remote):
        return remote

    hops = [h.strip() for h in request.META.get('HTTP_X_FORWARDED_FOR', '').split(',') if h.strip()]
    if len(hops) >= depth:
        return _valid_ip(hops[-depth]) or remote
    return remote


def is_local_request(request) -> bool:
    """True only for a loopback peer that no proxy forwarded.

    nginx to gunicorn on 127.0.0.1 — or a unix socket, where REMOTE_ADDR is empty —
    resolves every client to loopback, which turned the whole perimeter off.
    """
    if any(request.META.get(h) for h in FORWARDED_HEADERS):
        return False
    if not _valid_ip(request.META.get('REMOTE_ADDR')):
        return False
    return get_client_ip(request) in LOOPBACK_ADDRESSES
