import os
from unittest.mock import MagicMock, patch

from django.core.cache import cache
from django.test import RequestFactory, TestCase, override_settings

from nai_security import utils
from nai_security.utils import (
    get_country_from_ip,
    get_geoip_reader,
    is_local_request,
    resolve_geoip_db_path,
)


class IsLocalRequestTest(TestCase):
    """A loopback peer is only local if no proxy forwarded the request."""

    def setUp(self):
        self.factory = RequestFactory()

    def _make_request(self, **meta):
        request = self.factory.get('/')
        request.META.update(meta)
        return request

    def test_plain_loopback_is_local(self):
        self.assertTrue(is_local_request(self._make_request(REMOTE_ADDR='127.0.0.1')))

    def test_forwarded_loopback_is_not_local(self):
        request = self._make_request(
            REMOTE_ADDR='127.0.0.1',
            HTTP_X_FORWARDED_FOR='203.0.113.9',
        )
        self.assertFalse(is_local_request(request))

    def test_x_real_ip_alone_also_marks_it_proxied(self):
        request = self._make_request(REMOTE_ADDR='127.0.0.1', HTTP_X_REAL_IP='203.0.113.9')
        self.assertFalse(is_local_request(request))

    def test_empty_remote_addr_is_not_local(self):
        """gunicorn behind a unix socket leaves REMOTE_ADDR empty."""
        self.assertFalse(is_local_request(self._make_request(REMOTE_ADDR='')))

    def test_public_address_is_not_local(self):
        self.assertFalse(is_local_request(self._make_request(REMOTE_ADDR='8.8.8.8')))


class ResolveGeoipDbPathTest(TestCase):
    def test_none_and_empty(self):
        self.assertIsNone(resolve_geoip_db_path(None))
        self.assertIsNone(resolve_geoip_db_path(''))

    def test_file_path_unchanged(self):
        self.assertEqual(
            resolve_geoip_db_path('/var/lib/geoip/GeoLite2-Country.mmdb'),
            '/var/lib/geoip/GeoLite2-Country.mmdb',
        )

    def test_directory_appends_country_db(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(
                resolve_geoip_db_path(tmp),
                os.path.join(tmp, 'GeoLite2-Country.mmdb'),
            )


class GetCountryFromIPTest(TestCase):
    def setUp(self):
        cache.clear()

    def test_localhost_returns_none(self):
        self.assertIsNone(get_country_from_ip('127.0.0.1'))
        self.assertIsNone(get_country_from_ip('::1'))
        self.assertIsNone(get_country_from_ip('localhost'))

    def test_empty_ip_returns_none(self):
        self.assertIsNone(get_country_from_ip(''))
        self.assertIsNone(get_country_from_ip(None))

    def test_cache_hit(self):
        cache.set('geoip_country:8.8.8.8', 'US', 3600)
        self.assertEqual(get_country_from_ip('8.8.8.8'), 'US')

    def test_cache_hit_none_sentinel(self):
        cache.set('geoip_country:8.8.8.8', '__NONE__', 3600)
        self.assertIsNone(get_country_from_ip('8.8.8.8'))

    @patch('nai_security.utils.get_geoip_reader', return_value=None)
    def test_no_reader_returns_none(self, mock_reader):
        self.assertIsNone(get_country_from_ip('8.8.8.8'))

    @patch('nai_security.utils.get_geoip_reader')
    def test_successful_lookup(self, mock_get_reader):
        mock_reader = MagicMock()
        mock_response = MagicMock()
        mock_response.country.iso_code = 'DE'
        mock_reader.country.return_value = mock_response
        mock_get_reader.return_value = mock_reader

        result = get_country_from_ip('8.8.4.4')
        self.assertEqual(result, 'DE')
        self.assertEqual(cache.get('geoip_country:8.8.4.4'), 'DE')

    @override_settings(NAI_SECURITY_GEOIP_CACHE_SECONDS=7)
    @patch('nai_security.utils.get_geoip_reader')
    def test_the_cache_time_is_a_setting(self, mock_get_reader):
        mock_get_reader.return_value.country.return_value.country.iso_code = 'DE'
        with patch('nai_security.utils.cache', wraps=cache) as spy:
            get_country_from_ip('8.8.4.4')
        spy.set.assert_called_once_with('geoip_country:8.8.4.4', 'DE', 7)

    @patch('nai_security.utils.get_geoip_reader')
    def test_lookup_exception_returns_none_and_caches(self, mock_get_reader):
        mock_reader = MagicMock()
        mock_reader.country.side_effect = Exception('GeoIP error')
        mock_get_reader.return_value = mock_reader

        result = get_country_from_ip('8.8.4.4')
        self.assertIsNone(result)
        self.assertEqual(cache.get('geoip_country:8.8.4.4'), '__NONE__')


class GeoipReaderFailureTest(TestCase):
    """A missing database must not re-enter the load path once per request."""

    def setUp(self):
        utils._geoip_reader = None
        utils._geoip_load_failed = False

    def tearDown(self):
        utils._geoip_reader = None
        utils._geoip_load_failed = False

    @override_settings(GEOIP_PATH=None)
    def test_a_missing_database_is_logged_once_not_per_request(self):
        with self.assertLogs('nai_security.utils', level='WARNING') as logs:
            for _ in range(3):
                self.assertIsNone(get_geoip_reader())
        self.assertEqual(len(logs.records), 1)

    @override_settings(GEOIP_PATH=None)
    def test_the_load_path_is_not_re_entered_after_a_failure(self):
        with patch('nai_security.utils.resolve_geoip_db_path', return_value=None) as resolve:
            get_geoip_reader()
            get_geoip_reader()
        self.assertEqual(resolve.call_count, 1)
