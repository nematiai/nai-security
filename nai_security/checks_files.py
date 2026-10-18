"""Deploy checks on the files we publish from our own site."""

import re
from pathlib import Path

from django.conf import settings
from django.core.checks import Tags, Warning, register

from .paths import is_dangerous_path

DISALLOW = re.compile(r"^\s*Disallow:\s*(\S+)", re.IGNORECASE | re.MULTILINE)
ADMIN_PREFIXES = ("/admin", "/django-admin")


def _robots_file():
    roots = list(getattr(settings, "STATICFILES_DIRS", []))
    for name in ("STATIC_ROOT", "BASE_DIR"):
        root = getattr(settings, name, None)
        if root:
            roots.append(root)
    for root in roots:
        try:
            candidate = Path(root) / "robots.txt"
            if candidate.is_file():
                return candidate, candidate.read_text(errors="replace")
        except (OSError, TypeError, ValueError):
            continue
    return None, None


@register(Tags.security, deploy=True)
def check_robots_disclosure(app_configs, **kwargs):
    path, text = _robots_file()
    if not text:
        return []
    leaks = sorted(
        {
            entry
            for entry in DISALLOW.findall(text)
            if entry not in ("/", "*") and (is_dangerous_path(entry) or entry.lower().startswith(ADMIN_PREFIXES))
        }
    )
    if not leaks:
        return []
    return [
        Warning(
            f"robots.txt names paths that should stay secret: {', '.join(leaks)}",
            hint="robots.txt is the first file a scanner reads, and Disallow is a list of the "
            "places you care about. A crawler that obeys it skips them; one that does not "
            "now has a map. Remove the entries and keep the paths unreachable instead — "
            f"SecurityMiddleware already 403s the ones it recognizes. File: {path}",
            id="nai_security.W009",
        )
    ]
