"""The GeoIP refresh command overwrites the database country blocking depends on."""

import hashlib
import os
import stat
import tempfile
from unittest.mock import patch

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase, override_settings

PAYLOAD = b'fake-mmdb-bytes'
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()


class _FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def read(self, _size):
        chunk, self._payload = self._payload, b''
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _urlopen(payload=PAYLOAD):
    return patch('urllib.request.urlopen', return_value=_FakeResponse(payload))


def _readable():
    return patch('nai_security.management.commands.download_geoip.Command._verify_readable')


class DownloadGeoIPTest(TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.target = os.path.join(self.tmp.name, 'GeoLite2-Country.mmdb')
        self.staging = f"{self.target}.download"

    def _existing_db(self, content=b'previous-database'):
        with open(self.target, 'wb') as handle:
            handle.write(content)

    def test_installs_when_checksum_matches(self):
        with _urlopen(), _readable():
            call_command('download_geoip', output=self.target, sha256=DIGEST)
        with open(self.target, 'rb') as handle:
            self.assertEqual(handle.read(), PAYLOAD)
        self.assertFalse(os.path.exists(self.staging))

    @override_settings(NAI_SECURITY_GEOIP_DOWNLOAD_TIMEOUT=9)
    def test_the_download_timeout_is_a_setting(self):
        with _urlopen() as urlopen, _readable():
            call_command('download_geoip', output=self.target, sha256=DIGEST)
        self.assertEqual(urlopen.call_args.kwargs['timeout'], 9)

    def test_checksum_mismatch_raises_and_keeps_existing_database(self):
        self._existing_db()
        with _urlopen(), _readable(), self.assertRaises(CommandError):
            call_command('download_geoip', output=self.target, sha256='0' * 64)
        with open(self.target, 'rb') as handle:
            self.assertEqual(handle.read(), b'previous-database')
        self.assertFalse(os.path.exists(self.staging))

    def test_download_error_raises_and_keeps_existing_database(self):
        self._existing_db()
        with patch('urllib.request.urlopen', side_effect=OSError('connection reset')), self.assertRaises(CommandError):
            call_command('download_geoip', output=self.target)
        with open(self.target, 'rb') as handle:
            self.assertEqual(handle.read(), b'previous-database')
        self.assertFalse(os.path.exists(self.staging))

    def test_unreadable_database_raises_and_keeps_existing_database(self):
        self._existing_db()
        with _urlopen(), self.assertRaises(CommandError):
            call_command('download_geoip', output=self.target, sha256=DIGEST)
        with open(self.target, 'rb') as handle:
            self.assertEqual(handle.read(), b'previous-database')

    @override_settings(NAI_SECURITY_GEOIP_RELEASE='2030.01.01', NAI_SECURITY_GEOIP_SHA256=DIGEST)
    def test_release_and_checksum_come_from_the_settings(self):
        with _urlopen() as urlopen, _readable():
            call_command('download_geoip', output=self.target)
        self.assertIn('/2030.01.01/', urlopen.call_args.args[0])

    @override_settings(NAI_SECURITY_GEOIP_RELEASE='')
    def test_no_release_refuses(self):
        with self.assertRaisesMessage(CommandError, 'NAI_SECURITY_GEOIP_RELEASE'):
            call_command('download_geoip', output=self.target)

    @override_settings(GEOIP_PATH='')
    def test_no_output_and_no_geoip_path_refuses(self):
        with self.assertRaisesMessage(CommandError, 'GEOIP_PATH'):
            call_command('download_geoip', sha256=DIGEST)

    @override_settings(GEOIP_PATH='/nowhere', NAI_SECURITY_MAXMIND_ACCOUNT_ID='1', NAI_SECURITY_MAXMIND_LICENSE_KEY='k')
    def test_no_asn_output_and_no_asn_path_refuses(self):
        with self.assertRaisesMessage(CommandError, 'NAI_SECURITY_GEOIP_ASN_PATH'):
            call_command('download_geoip', edition='ASN')

    def test_custom_release_without_checksum_refuses_to_install(self):
        self._existing_db()
        with _urlopen(), _readable(), self.assertRaises(CommandError):
            call_command('download_geoip', output=self.target, release='2020.01.01')
        with open(self.target, 'rb') as handle:
            self.assertEqual(handle.read(), b'previous-database')
        self.assertFalse(os.path.exists(self.staging))

    def test_allow_unverified_opts_in_to_an_unchecksummed_release(self):
        with _urlopen(), _readable():
            call_command('download_geoip', output=self.target, release='2020.01.01', allow_unverified=True)
        with open(self.target, 'rb') as handle:
            self.assertEqual(handle.read(), PAYLOAD)

    def test_checksum_error_is_not_rewrapped(self):
        with _urlopen(), _readable(), self.assertRaises(CommandError) as ctx:
            call_command('download_geoip', output=self.target, sha256='0' * 64)
        self.assertNotIn('GeoIP download failed', str(ctx.exception))

    def test_download_error_keeps_the_original_cause(self):
        with (
            patch('urllib.request.urlopen', side_effect=OSError('connection reset')),
            self.assertRaises(CommandError) as ctx,
        ):
            call_command('download_geoip', output=self.target)
        self.assertIsInstance(ctx.exception.__cause__, OSError)

    def test_installed_database_is_not_world_writable(self):
        self.addCleanup(os.umask, os.umask(0))
        with _urlopen(), _readable():
            call_command('download_geoip', output=self.target, sha256=DIGEST)
        self.assertEqual(stat.S_IMODE(os.stat(self.target).st_mode), 0o644)

    @override_settings(NAI_SECURITY_GEOIP_SHA256='0' * 64)
    def test_settings_checksum_is_enforced(self):
        with _urlopen(), _readable(), self.assertRaises(CommandError):
            call_command('download_geoip', output=self.target)
