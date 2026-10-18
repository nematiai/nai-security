import hashlib
import os
import urllib.request

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from nai_security.utils import resolve_geoip_db_path


class Command(BaseCommand):
    help = 'Download MaxMind GeoLite2 Country database'

    # Pinned: `latest` is a moving target, so a build is not reproducible and the
    # bytes cannot be checksummed in advance. DEFAULT_SHA256 belongs to this tag
    # only — change one and you must change the other.
    DEFAULT_RELEASE = "2026.09.01"
    DEFAULT_SHA256 = "7e5e06e029f44384ea9a6f086b20b6a09614922b9161de69b90a2598cf14225b"
    URL_TEMPLATE = "https://github.com/P3TERX/GeoLite.mmdb/releases/download/{release}/GeoLite2-Country.mmdb"

    def add_arguments(self, parser):
        parser.add_argument('--output', type=str, help='Output path for the database file')
        parser.add_argument('--release', type=str, help='Release tag to download')
        parser.add_argument('--sha256', type=str, help='Expected SHA-256 of the downloaded file')
        parser.add_argument(
            '--allow-unverified', action='store_true', help='Install without a checksum, trusting the mirror'
        )

    def handle(self, *args, **options):
        release = (
            options.get('release') or getattr(settings, 'NAI_SECURITY_GEOIP_RELEASE', None) or self.DEFAULT_RELEASE
        )
        expected = (
            options.get('sha256')
            or getattr(settings, 'NAI_SECURITY_GEOIP_SHA256', None)
            or (self.DEFAULT_SHA256 if release == self.DEFAULT_RELEASE else None)
        )

        output_path = options.get('output') or getattr(settings, 'GEOIP_PATH', None)
        output_path = resolve_geoip_db_path(output_path)
        if not output_path:
            output_path = os.path.join(settings.BASE_DIR, 'geoip', 'GeoLite2-Country.mmdb')

        output_dir = os.path.dirname(output_path)
        if output_dir:
            os.makedirs(output_dir, exist_ok=True)

        url = self.URL_TEMPLATE.format(release=release)
        self.stdout.write(f"Downloading GeoLite2-Country {release}")
        self.stdout.write(f"URL: {url}")
        self.stdout.write(f"Output: {output_path}")

        # Stage beside the target: a failed or corrupt download must never replace
        # a working database, and country blocking fails open without one.
        staging = f"{output_path}.download"
        try:
            digest = self._fetch(url, staging)
            self._verify_checksum(digest, expected, options.get('allow_unverified'))
            self._verify_readable(staging)
            os.chmod(staging, 0o644)
            os.replace(staging, output_path)
        except CommandError:
            self._discard(staging)
            raise
        except Exception as exc:
            self._discard(staging)
            raise CommandError(f"GeoIP download failed, existing database left untouched: {exc}") from exc

        self.stdout.write(
            self.style.SUCCESS(f"Installed {output_path} ({os.path.getsize(output_path)} bytes, sha256 {digest})")
        )

    def _fetch(self, url, staging):
        sha256 = hashlib.sha256()
        with urllib.request.urlopen(url, timeout=120) as response, open(staging, 'wb') as handle:  # noqa: S310
            for chunk in iter(lambda: response.read(1 << 20), b''):
                sha256.update(chunk)
                handle.write(chunk)
        return sha256.hexdigest()

    def _verify_checksum(self, digest, expected, allow_unverified):
        if not expected:
            if not allow_unverified:
                raise CommandError(
                    "No expected SHA-256 for this release — refusing to install unverified. "
                    f"Re-run with --sha256 {digest} once you trust those bytes, "
                    "or with --allow-unverified."
                )
            self.stdout.write(self.style.WARNING(f"--allow-unverified: installed UNVERIFIED. Record: {digest}"))
            return
        if digest != expected:
            raise CommandError(f"SHA-256 mismatch: expected {expected}, got {digest}")
        self.stdout.write(self.style.SUCCESS(f"SHA-256 verified: {digest}"))

    def _verify_readable(self, staging):
        try:
            import geoip2.database
        except ImportError:
            self.stdout.write(self.style.WARNING("geoip2 not installed — database not opened"))
            return
        with geoip2.database.Reader(staging) as reader:
            self.stdout.write(self.style.SUCCESS(f"Readable: 8.8.8.8 -> {reader.country('8.8.8.8').country.iso_code}"))

    def _discard(self, staging):
        try:
            os.unlink(staging)
        except OSError:
            pass
