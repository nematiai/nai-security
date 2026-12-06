"""The registrable domain (the Public Suffix List's eTLD+1), so x1.evil.io and x2.evil.io count as one
owner, evil.io. Needs nai-security[psl]; without it, or for a name the list cannot split, the exact domain."""

import functools


@functools.cache
def _psl():
    try:
        from publicsuffixlist import PublicSuffixList
    except ImportError:
        return None
    return PublicSuffixList()


def private_suffix(domain: str) -> str | None:
    """The eTLD+1, or None without nai-security[psl] or for a name the list cannot split (co.uk, io)."""
    psl = _psl() if domain else None
    return psl.privatesuffix(domain) if psl else None


def registrable_domain(domain: str) -> str:
    return private_suffix(domain) or domain
