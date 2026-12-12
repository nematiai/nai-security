import time
from urllib.parse import urljoin, urlsplit

import requests
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import DatabaseError

from nai_security.access import lines
from nai_security.models import SecuritySettings

MAX_REDIRECTS = 5


def is_access_login(url: str) -> bool:
    parts = urlsplit(url)
    return (parts.hostname or '').endswith('.cloudflareaccess.com') or parts.path.startswith('/cdn-cgi/access/')


def probe(url: str) -> tuple[int, str]:
    """(status, where it ended). Follows redirects on the same host only; 0 means no answer."""
    host = urlsplit(url).hostname
    for _ in range(MAX_REDIRECTS):
        try:
            with requests.get(
                url,
                timeout=float(settings.NAI_SECURITY_CLOUDFLARE_TIMEOUT),
                allow_redirects=False,
                stream=True,
                headers={'User-Agent': 'nai-security check_endpoints'},
            ) as response:
                status, target = response.status_code, response.headers.get('Location')
        except requests.RequestException as exc:
            return 0, type(exc).__name__
        if status not in (301, 302, 303, 307, 308) or not target:
            return status, url
        url = urljoin(url, target)
        if is_access_login(url) or urlsplit(url).hostname != host:
            return status, url
    return 0, f"redirects in a loop: {url}"


def verdict(private: bool, status: int, end: str) -> tuple[bool, str]:
    """(is it right, why)."""
    if is_access_login(end):
        return private, "protected by Cloudflare Access" if private else "BLOCKED: clients cannot reach it"
    if status == 0 or status >= 500:
        return False, "DOWN"
    if status == 404:
        return private, "not found"
    if status in (401, 403):
        return private, "protected" if private else "REFUSED"
    if status < 300:
        return not private, "EXPOSED: anyone can open it" if private else "open"
    return False, "redirects to another site" if status < 400 else "UNEXPECTED"


class Command(BaseCommand):
    help = (
        "Check from outside that private pages are closed and public ones open, one request each. Private pages are the "
        "--private ones plus every line of SecuritySettings.private_paths without a *. Exits non-zero on a problem."
    )

    def add_arguments(self, parser):
        parser.add_argument('sites', nargs='+', help="Your own sites, e.g. https://example.com")
        parser.add_argument('--private', action='append', default=[], metavar='PATH')
        parser.add_argument('--public', action='append', default=[], metavar='PATH')
        parser.add_argument('--pause', type=float, default=0.5, help="Seconds between requests")

    def handle(self, *args, **options):
        private = dict.fromkeys([*options['private'], *self._configured()], True)
        paths = [*private.items(), *((path, False) for path in options['public'])]
        if not paths:
            raise CommandError("Nothing to check: pass --private or --public, or fill private_paths in the admin.")
        wrong = 0
        for site in options['sites']:
            base = site if '://' in site else f"https://{site}"
            for path, is_private in paths:
                status, end = probe(urljoin(base, path))
                right, why = verdict(is_private, status, end)
                wrong += not right
                style = self.style.SUCCESS if right else self.style.ERROR
                kind = 'private' if is_private else 'public'
                self.stdout.write(style(f"{status or '---':>3}  {kind:7}  {urljoin(base, path)}  {why} ({end})"))
                time.sleep(options['pause'])
        if wrong:
            raise CommandError(f"{wrong} of {len(paths) * len(options['sites'])} endpoints are wrong.")

    @staticmethod
    def _configured() -> list[str]:
        try:
            return [path for path in lines(SecuritySettings.get_settings().private_paths) if '*' not in path]
        except DatabaseError:
            return []
