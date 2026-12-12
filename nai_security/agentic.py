"""Marks agentic attack frameworks (ARTEX, HexStrike, Decepticon...) leave on a request, and the user
agents of AI coding assistants' page readers. Indicators from ThreatDefence/agentic-attack-detections
(MIT), refreshed per release."""

import re
from urllib.parse import unquote

_UA = re.compile(
    r"(?<![a-z0-9])artex-(?:readonly|pentest|audit|verify|spawn|enrich|worker)/"
    r"|(?<![a-z0-9])artex-(?:i21861-canary|authorized-pentest)"
    r"|mozilla/5\.0 (?:artex\b|\(artex\))"
    r"|scopeweaver|spa-api-recon|antifox-enrich/|hexstrike-(?:http-framework|browseragent)/"
    r"|cyberstrikeai-webshell/|fuzz faster u fool v2\.1\.0-dev"
    r"|mozilla/5\.0 \(compatible exploit\)|reconprobe/1\.0|(?<![a-z0-9-])decepticon/"
    r"|<(?:chrome|firefox|current)_ver>",
    re.IGNORECASE,
)
# Case-sensitive: lowercased, "artex/1.0" would also match "Cartex/1.0".
_UA_CASED = re.compile(
    r"(?<![A-Za-z0-9])ArtEx(?:Verify)?/1\.0|^(?:CyberStrikeAI/|artex-agent|artex-judge-|artex-auth-pentest)"
)
_MARKERS = (
    'zzz-nonexistent-xyz123',
    'zzz_nonexistent_abc.txt',
    'notexist-xyz',
    'artex_write_probe',
    'artx_persist_ok',
    'artex_control_marker_zz9q',
    'artex-probe-',
    'code=aaaa&state=notvalidb64!!',
    'hexstrikexsstest123',
    'osprobe_',
)
_HEADERS = ('X-ARTX-KEY', 'X-ARTEX-Replay-Nonce')
# A JWT header with "alg" none/None/NONE, typ first or not. base64 is case-sensitive: never lowercase it.
_ALG_NONE = re.compile(r"eyJ(?:0eXAiOiJKV1QiLCJ)?hbGciOiJ(?:ub25l|Ob25l|OT05F)I")
_READER_PREFIXES = ('QwenCode/', 'KimiCLI/', 'opencode/', 'agent-zero/')

# Rules another site's page can make a visitor's browser send: refused, but never held against the visitor.
PAGE_RULES = frozenset({'AGENT_MARKER', 'JWT_ALG_NONE'})


def agentic_fingerprint(request) -> str | None:
    """The rule a request matches: AGENT_UA, AGENT_MARKER, AGENT_HEADER or JWT_ALG_NONE; None when clean."""
    user_agent = request.META.get('HTTP_USER_AGENT', '')
    if user_agent and (_UA.search(user_agent) or _UA_CASED.search(user_agent)):
        return 'AGENT_UA'
    url = f"{request.path}?{request.META.get('QUERY_STRING', '')}"
    haystack = f"{url}\n{unquote(url)}".lower()
    if any(marker in haystack for marker in _MARKERS):
        return 'AGENT_MARKER'
    if any(name in request.headers for name in _HEADERS):
        return 'AGENT_HEADER'
    tokens = f"{url}\n{request.META.get('HTTP_AUTHORIZATION', '')}\n{request.META.get('HTTP_COOKIE', '')}"
    return 'JWT_ALG_NONE' if _ALG_NONE.search(tokens) else None


def is_page_reader(user_agent: str) -> bool:
    """An AI coding assistant fetching a page a person asked about: legitimate alone, never blocked for it."""
    return 'Claude-User (claude-code/' in user_agent or user_agent.startswith(_READER_PREFIXES)
