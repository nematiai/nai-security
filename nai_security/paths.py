"""Paths that must not be public on our own site."""

import posixpath
import re

from django.conf import settings as django_settings
from django.core.exceptions import ImproperlyConfigured

ALLOWED_DOT_PREFIXES = ("/.well-known",)

DANGEROUS_PATH_PREFIXES = (
    "/server-status",
    "/server-info",
    "/phpinfo",
    "/wp-config.php",
    "/web.config",
    "/id_rsa",
)

# Never a legitimate route on a Django app: editor and backup leftovers, database
# dumps, logs, and the scripting extensions Django does not execute.
DANGEROUS_SUFFIXES = (
    ".bak",
    ".old",
    ".orig",
    ".save",
    ".swp",
    ".swo",
    ".tmp",
    ".sql",
    ".log",
    ".pem",
    ".key",
    ".sqlite",
    ".sqlite3",
    ".db",
    ".php",
    ".php5",
    ".phtml",
    ".asp",
    ".aspx",
    ".jsp",
    ".cgi",
)

# Only suspicious at the site root — a backup someone dropped beside the app. Deeper
# down these are ordinary user downloads.
ROOT_ARCHIVE_SUFFIXES = (".zip", ".tar", ".tar.gz", ".tgz", ".rar", ".7z", ".gz", ".bz2")

_REPEATED_SLASHES = re.compile(r"/{2,}")


def _normalize(path: str) -> str:
    return posixpath.normpath(_REPEATED_SLASHES.sub("/", path)).lower()


def under(path: str, prefix: str) -> bool:
    """path is prefix or below it; both normalized. "/" covers every path."""
    return prefix == "/" or path == prefix or path.startswith(prefix + "/")


def is_dangerous_path(path: str) -> bool:
    if not path:
        return False
    p = _normalize(path)
    segments = [segment for segment in p.split("/") if segment]
    if segments and "/" + segments[0] in ALLOWED_DOT_PREFIXES:
        segments = segments[1:]
    if any(segment.startswith(".") for segment in segments):
        return True
    if p.endswith(DANGEROUS_SUFFIXES):
        return True
    if len(segments) == 1 and p.endswith(ROOT_ARCHIVE_SUFFIXES):
        return True
    return any(p == prefix or p.startswith((prefix + "/", prefix + ".")) for prefix in DANGEROUS_PATH_PREFIXES)


def exempt_path_matcher():
    """Compile NAI_SECURITY_EXEMPT_PATHS into a `path -> bool` callable."""
    configured = django_settings.NAI_SECURITY_EXEMPT_PATHS
    if any(p.strip() == '*' for p in configured):
        raise ImproperlyConfigured(
            "NAI_SECURITY_EXEMPT_PATHS contains '*', which exempts every request and "
            "disables SecurityMiddleware entirely. Remove the middleware instead."
        )
    # A trailing '*' exempts a whole subtree, so a parameterized route like
    # '/exports/<uuid>.sql' can opt out without disabling extension blocking.
    exact = {_normalize(p) for p in configured if p and not p.endswith('*')}
    prefixes = tuple(_normalize(p[:-1]) for p in configured if p.endswith('*') and p[:-1])

    def is_exempt(path: str) -> bool:
        # Both sides normalized and prefixes anchored to a segment: '/exports/*' is not
        # reachable as '/exports/../.env' and does not cover '/exports-internal/.env'.
        p = _normalize(path)
        return p in exact or any(p == prefix or p.startswith(prefix + '/') for prefix in prefixes)

    return is_exempt
