"""Email domains that cannot receive mail: names reserved by RFC 2606 / RFC 6761 and, when enabled,
domains whose DNS names no mail server (RFC 5321 section 5.1 implicit MX, RFC 7505 Null MX)."""

import logging

from django.conf import settings

from ..cache import cache, key_digest
from .velocity import email_domain

logger = logging.getLogger(__name__)

RESERVED_DOMAINS = frozenset({'example.com', 'example.net', 'example.org'})
RESERVED_TLDS = frozenset({'test', 'example', 'invalid', 'localhost'})


def is_reserved_domain(domain: str) -> bool:
    labels = domain.strip().rstrip('.').lower().split('.')
    return labels[-1] in RESERVED_TLDS or '.'.join(labels[-2:]) in RESERVED_DOMAINS


def is_undeliverable_domain(email: str, row=None) -> bool:
    """No mail can reach the address: it has no domain, a reserved one, or (with mx_check_enabled on row,
    default the current settings) one without a mail server. A DNS failure counts as deliverable."""
    from ..models import SecuritySettings

    domain = email_domain(email)
    if not domain or is_reserved_domain(domain):
        return True
    return (row or SecuritySettings.get_settings()).mx_check_enabled and not has_mail_server(domain)


def has_mail_server(domain: str) -> bool:
    key = f"sec_mx:{key_digest(domain)}"
    cached = cache.get(key)
    if cached is not None:
        return cached
    verdict = _lookup(domain)
    if verdict is None:
        return True
    cache.set(key, verdict, int(settings.NAI_SECURITY_MX_CACHE_SECONDS))
    return verdict


def _lookup(domain: str) -> bool | None:
    """True / False from DNS, None when DNS could not say (timeout, no resolver, no dnspython)."""
    try:
        import dns.exception
        import dns.name
        import dns.resolver
    except ImportError:
        logger.warning("mx_check_enabled needs nai-security[dns]; MX check skipped")
        return None
    timeout = float(settings.NAI_SECURITY_MX_TIMEOUT)
    try:
        records = list(dns.resolver.resolve(domain, 'MX', lifetime=timeout))
        return not (len(records) == 1 and records[0].preference == 0 and records[0].exchange == dns.name.root)
    except dns.resolver.NXDOMAIN:
        return False
    except dns.resolver.NoAnswer:
        pass
    except dns.exception.DNSException:
        return None
    for rdtype in ('A', 'AAAA'):
        try:
            dns.resolver.resolve(domain, rdtype, lifetime=timeout)
            return True
        except dns.resolver.NoAnswer:
            continue
        except dns.resolver.NXDOMAIN:
            return False
        except dns.exception.DNSException:
            return None
    return False
