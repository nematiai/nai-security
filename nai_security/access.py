"""Cloudflare Access, checked again at the origin: a private path answers only to a request carrying a token Access
signed. Cloudflare checks it too, but a request sent straight to this server never met Cloudflare.
Which paths, which team and which applications all come from SecuritySettings; nothing is built in."""

import logging
import re

import requests
from django.conf import settings

from .cache import cache, rule_cache_seconds
from .paths import _REPEATED_SLASHES, _normalize

logger = logging.getLogger(__name__)

HEADER = 'Cf-Access-Jwt-Assertion'
TEAM = re.compile(r'[a-z0-9][a-z0-9-]*\.cloudflareaccess\.com')
MAX_TOKEN = 8192
LEEWAY_SECONDS = 30
KEYS_SECONDS = 7 * 86400  # Access keeps a rotated-out key valid for 7 days


class Unavailable(Exception):
    """The token could not be checked: no signing keys, or PyJWT is not installed. Not the visitor's fault."""


def lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip()]


def _glob(pattern: str, path: str) -> bool:
    """'*' matches anything, slashes too. Linear: a regex here would let a long path stall the worker."""
    head, *rest = pattern.split('*')
    if not path.startswith(head):
        return False
    if not rest:
        return path == head
    at = len(head)
    for part in rest[:-1]:
        at = path.find(part, at)
        if at < 0:
            return False
        at += len(part)
    return len(path) - at >= len(rest[-1]) and path.endswith(rest[-1])


def is_private(paths: str, *requested: str) -> bool:
    """Whether a requested path is on a private line or below it. Each is tried as sent and normalized, because
    Django routes '/private/../x' to a catch-all under /private/ while its normal form is '/x'."""
    forms = {form for path in requested for form in (_normalize(path), _REPEATED_SLASHES.sub('/', path).lower())}
    patterns = [_normalize(line).removesuffix('/*') for line in lines(paths)]
    return any(_glob(p, form) or _glob(f"{p}/*", form) for p in patterns for form in forms)


def _fetch(team: str) -> dict | None:
    try:
        response = requests.get(
            f"https://{team}/cdn-cgi/access/certs",
            timeout=float(settings.NAI_SECURITY_CLOUDFLARE_TIMEOUT),
            allow_redirects=False,
        )
        response.raise_for_status()
        keys = response.json()
    except (requests.RequestException, ValueError) as exc:
        logger.error("Cloudflare Access signing keys not fetched: %s", type(exc).__name__)
        return None
    if not isinstance(keys, dict) or not keys.get('keys'):
        logger.error("Cloudflare Access answered without signing keys")
        return None
    cache.set(f"sec_access_keys:{team}", keys, KEYS_SECONDS)
    cache.set(f"sec_access_keys:{team}:fresh", 1, rule_cache_seconds())
    return keys


def _find(keys: dict, kid: str):
    import jwt

    try:
        return next((key for key in jwt.PyJWKSet.from_dict(keys).keys if key.key_id == kid), None)
    except jwt.PyJWTError as exc:
        raise Unavailable(f"signing keys not usable: {type(exc).__name__}") from exc


def _signing_key(team: str, kid: str):
    """The public key named kid. Keys are re-read every NAI_SECURITY_RULE_CACHE_SECONDS; with none yet, or for an
    unknown kid, at most once per NAI_SECURITY_BLOCK_MISS_CACHE_SECONDS, so forged tokens cannot flood Cloudflare."""
    name, retry = f"sec_access_keys:{team}", int(settings.NAI_SECURITY_BLOCK_MISS_CACHE_SECONDS)
    keys = cache.get(name)
    if keys is None:
        keys = _fetch(team) if cache.add(f"{name}:cold", 1, retry) else None
    elif cache.add(f"{name}:fresh", 1, rule_cache_seconds()):
        keys = _fetch(team) or keys
    if keys is None:
        raise Unavailable("no signing keys")
    found = _find(keys, kid)
    if found is None and cache.add(f"{name}:unknown", 1, retry):
        found = _find(_fetch(team) or keys, kid)
    return found


def token_claims(request, team: str, audiences: str) -> dict | None:
    """The claims of a valid Access token for one of our applications, else None. Raises Unavailable."""
    token = request.headers.get(HEADER, '')
    if not token or len(token) > MAX_TOKEN or not team or not lines(audiences):
        return None
    try:
        import jwt
    except ImportError as exc:
        raise Unavailable("PyJWT is not installed: pip install nai-security[access]") from exc
    try:
        kid = jwt.get_unverified_header(token).get('kid')
        key = _signing_key(team, kid) if kid else None
        if key is None:
            return None
        return jwt.decode(
            token,
            key.key,
            algorithms=['RS256'],
            audience=lines(audiences),
            issuer=f"https://{team}",
            leeway=LEEWAY_SECONDS,
            options={'require': ['exp', 'iat', 'iss', 'aud']},
        )
    except jwt.PyJWTError as exc:
        logger.warning("Cloudflare Access token refused: %s", type(exc).__name__)
        return None
