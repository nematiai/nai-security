import hashlib
import io
import os
import tarfile
import tempfile
from unittest import mock

from django.contrib.auth.signals import user_logged_in
from django.core.cache import cache
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import RequestFactory, TestCase, override_settings

from nai_security.asn import get_asn, hosting_asns, is_hosting_ip
from nai_security.models import LoginHistory, SecurityLog
from tests._middleware_base import SecurityMiddlewareBaseTest, User
from tests._v240 import FakeResponse, set_security

MMDB = b'fake-mmdb-bytes'
CREDS = {'NAI_SECURITY_MAXMIND_ACCOUNT_ID': '123', 'NAI_SECURITY_MAXMIND_LICENSE_KEY': 'key'}


def _archive(edition='Country'):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:gz') as archive:
        info = tarfile.TarInfo(f'GeoLite2-{edition}_20261201/GeoLite2-{edition}.mmdb')
        info.size = len(MMDB)
        archive.addfile(info, io.BytesIO(MMDB))
    return buffer.getvalue()


class _Stream(FakeResponse):
    def __init__(self, body):
        super().__init__(text='')
        self.body = body

    def iter_content(self, _size):
        yield self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _maxmind(body, published=None):
    digest = published or hashlib.sha256(body).hexdigest()

    def get(url, **kwargs):
        if 'sha256' in url:
            return FakeResponse(text=f"{digest}  GeoLite2-Country_20261201.tar.gz\n")
        return _Stream(body)

    return mock.patch('nai_security.maxmind.requests.get', side_effect=get)


@override_settings(**CREDS)
class MaxMindUnreadableTest(TestCase):
    def test_a_checksummed_file_geoip2_cannot_open_keeps_the_existing_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'GeoLite2-Country.mmdb')
            with open(target, 'wb') as handle:
                handle.write(b'old')
            with _maxmind(_archive()), self.assertRaises(CommandError):
                call_command('download_geoip', output=target, stdout=io.StringIO())
            with open(target, 'rb') as handle:
                self.assertEqual(handle.read(), b'old')
            self.assertEqual(os.listdir(tmp), ['GeoLite2-Country.mmdb'])


@override_settings(**CREDS)
class MaxMindDownloadTest(TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.target = os.path.join(self.tmp.name, 'GeoLite2-Country.mmdb')
        readable = mock.patch('nai_security.management.commands.download_geoip.Command._verify_readable')
        readable.start()
        self.addCleanup(readable.stop)

    def test_installs_from_maxmind_after_checking_the_published_sha256(self):
        with _maxmind(_archive()) as get:
            call_command('download_geoip', output=self.target, stdout=io.StringIO())
        with open(self.target, 'rb') as handle:
            self.assertEqual(handle.read(), MMDB)
        self.assertEqual(get.call_args.kwargs['auth'], ('123', 'key'))
        self.assertEqual(os.listdir(self.tmp.name), ['GeoLite2-Country.mmdb'])

    def test_a_checksum_mismatch_keeps_the_existing_database(self):
        with open(self.target, 'wb') as handle:
            handle.write(b'previous')
        with _maxmind(_archive(), published='0' * 64), self.assertRaises(CommandError):
            call_command('download_geoip', output=self.target, stdout=io.StringIO())
        with open(self.target, 'rb') as handle:
            self.assertEqual(handle.read(), b'previous')

    @override_settings(NAI_SECURITY_GEOIP_DOWNLOAD_TIMEOUT=9)
    def test_the_download_timeout_is_a_setting(self):
        with _maxmind(_archive()) as get:
            call_command('download_geoip', output=self.target, stdout=io.StringIO())
        self.assertEqual({c.kwargs['timeout'] for c in get.call_args_list}, {9})

    def test_asn_edition(self):
        target = os.path.join(self.tmp.name, 'GeoLite2-ASN.mmdb')
        with _maxmind(_archive('ASN')):
            call_command('download_geoip', edition='ASN', output=target, stdout=io.StringIO())
        self.assertTrue(os.path.exists(target))


class NoCredentialsTest(TestCase):
    def test_asn_needs_credentials(self):
        with self.assertRaises(CommandError):
            call_command('download_geoip', edition='ASN', stdout=io.StringIO())


class HostingTest(SecurityMiddlewareBaseTest):
    @override_settings(NAI_SECURITY_GEOIP_CACHE_SECONDS=0)
    def test_the_asn_cache_time_follows_the_geoip_setting(self):
        reader = mock.Mock(**{'asn.return_value.autonomous_system_number': 16509})
        with mock.patch('nai_security.asn._get_reader', return_value=reader):
            self.assertEqual(get_asn('3.3.3.3'), 16509)
        self.assertIsNone(cache.get('geoip_asn:3.3.3.3'))

    def test_default_list_and_override(self):
        self.assertIn(16509, hosting_asns())
        with override_settings(NAI_SECURITY_HOSTING_ASNS=[1]):
            self.assertEqual(hosting_asns(), frozenset({1}))

    def test_hosting_traffic_is_refused_on_listed_paths_only(self):
        set_security(hosting_blocked_paths='/accounts/signup/\n')
        with mock.patch('nai_security.asn.get_asn', return_value=16509):
            self.assertTrue(is_hosting_ip('3.3.3.3'))
            self.assertEqual(self.middleware(self._make_request('/accounts/signup/', ip='3.3.3.3')).status_code, 403)
            self.assertEqual(self.middleware(self._make_request('/', ip='3.3.3.3')).status_code, 200)
        self.assertEqual(SecurityLog.objects.get().action, 'HOSTING_BLOCK')

    def test_a_login_from_hosting_is_flagged(self):
        set_security(flag_hosting_logins=True, alert_on_new_country=False)
        user = User.objects.create_user('u', password='x')
        request = RequestFactory().post('/login/')
        request.META['REMOTE_ADDR'] = '3.3.3.3'
        request.session = mock.MagicMock(session_key='s')
        with (
            mock.patch('nai_security.signals.is_hosting_ip', return_value=True),
            mock.patch('nai_security.signals.get_asn', return_value=16509),
        ):
            user_logged_in.send(sender=User, request=request, user=user)
        self.assertIn('AS16509', LoginHistory.objects.get().suspicious_reason)
