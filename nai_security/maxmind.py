"""GeoLite2 straight from MaxMind with the operator's own free account, as the GeoLite2 EULA expects."""

import hashlib
import tarfile

import requests
from django.conf import settings

DOWNLOAD_URL = 'https://download.maxmind.com/geoip/databases/GeoLite2-{edition}/download?suffix={suffix}'


def credentials() -> tuple[str, str] | None:
    account, key = str(settings.NAI_SECURITY_MAXMIND_ACCOUNT_ID), settings.NAI_SECURITY_MAXMIND_LICENSE_KEY
    return (account, key) if account and key else None


def download_timeout() -> float:
    return float(settings.NAI_SECURITY_GEOIP_DOWNLOAD_TIMEOUT)


def _get(edition: str, suffix: str, auth, stream=False):
    # requests drops the Authorization header on the redirect to the storage host; urllib would not.
    response = requests.get(
        DOWNLOAD_URL.format(edition=edition, suffix=suffix), auth=auth, timeout=download_timeout(), stream=stream
    )
    response.raise_for_status()
    return response


def download(edition: str, auth, archive_path: str, mmdb_path: str) -> str:
    """Fetch the tar.gz, check it against MaxMind's published SHA-256, extract the .mmdb.
    Returns the archive digest; raises ValueError on a mismatch."""
    expected = _get(edition, 'tar.gz.sha256', auth).text.split()[0].lower()
    digest = hashlib.sha256()
    with _get(edition, 'tar.gz', auth, stream=True) as response, open(archive_path, 'wb') as handle:
        for chunk in response.iter_content(1 << 20):
            digest.update(chunk)
            handle.write(chunk)
    if digest.hexdigest() != expected:
        raise ValueError(f"SHA-256 mismatch: MaxMind published {expected}, got {digest.hexdigest()}")
    with tarfile.open(archive_path, 'r:gz') as archive:
        member = next(
            (m for m in archive.getmembers() if m.isfile() and m.name.endswith(f'GeoLite2-{edition}.mmdb')), None
        )
        if member is None:
            raise ValueError(f"GeoLite2-{edition}.mmdb not found in the archive")
        source = archive.extractfile(member)
        if source is None:
            raise ValueError(f"GeoLite2-{edition}.mmdb is not a regular file")
        with source, open(mmdb_path, 'wb') as handle:
            handle.write(source.read())
    return digest.hexdigest()
