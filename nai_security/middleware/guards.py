"""Request checks added in 2.4.0, each returning (action, details) to deny or None to pass."""

from ..asn import get_asn, is_hosting_ip
from ..crawlers import claimed_crawler
from ..honeypot import prefixes
from ..networks import crawler_index
from ..paths import _normalize


def fake_crawler(row, ip_address: str, user_agent: str):
    """A crawler name in the User-Agent from outside that crawler's published ranges.
    A crawler whose ranges were never synced is not judged: no list, no verdict."""
    if not row.verify_crawlers or not user_agent:
        return None
    claimed = claimed_crawler(user_agent)
    if claimed is None:
        return None
    index = crawler_index()
    if claimed not in index.tags or claimed in index.tags_for(ip_address):
        return None
    return 'FAKE_CRAWLER', f"Claims {claimed}"


def hosting_network(row, request, ip_address: str):
    if not row.hosting_blocked_paths:
        return None
    path = _normalize(request.path)
    if not any(path == p or path.startswith(p + '/') for p in prefixes(row.hosting_blocked_paths)):
        return None
    if not is_hosting_ip(ip_address):
        return None
    return 'HOSTING_BLOCK', f"AS{get_asn(ip_address)}"
