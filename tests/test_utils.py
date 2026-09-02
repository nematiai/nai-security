import os
from unittest.mock import MagicMock, patch

from django.core.cache import cache
from django.test import RequestFactory, TestCase, override_settings

from nai_security.paths import is_dangerous_path
from nai_security.utils import (
    get_client_ip,
    get_country_from_ip,
    parse_user_agent,
    resolve_geoip_db_path,
)

# ------------------------------------------------------------------
# get_client_ip
# ------------------------------------------------------------------

class GetClientIPTest(TestCase):

    def setUp(self):
        self.factory = RequestFactory()

    def _make_request(self, **meta):
        request = self.factory.get('/')
        request.META.update(meta)
        return request

    def test_remote_addr(self):
        request = self._make_request(REMOTE_ADDR='1.2.3.4')
        self.assertEqual(get_client_ip(request), '1.2.3.4')

    def test_ignores_forwarded_headers_by_default(self):
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='5.6.7.8',
            HTTP_X_REAL_IP='3.3.3.3',
            REMOTE_ADDR='1.2.3.4',
        )
        self.assertEqual(get_client_ip(request), '1.2.3.4')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=True)
    def test_x_forwarded_for_single(self):
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='5.6.7.8',
            REMOTE_ADDR='127.0.0.1',
        )
        self.assertEqual(get_client_ip(request), '5.6.7.8')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=True)
    def test_x_forwarded_for_chain_reads_from_the_right(self):
        """One trusted proxy means the client is the LAST hop it appended."""
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='5.6.7.8, 10.0.0.1, 10.0.0.2',
            REMOTE_ADDR='127.0.0.1',
        )
        self.assertEqual(get_client_ip(request), '10.0.0.2')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=True)
    def test_x_forwarded_for_with_spaces(self):
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='  9.9.9.9 , 10.0.0.1',
            REMOTE_ADDR='127.0.0.1',
        )
        self.assertEqual(get_client_ip(request), '10.0.0.1')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=True)
    def test_client_cannot_spoof_by_prepending(self):
        """The client sent '1.2.3.4'; the proxy appended its real address."""
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='1.2.3.4, 203.0.113.9',
            REMOTE_ADDR='127.0.0.1',
        )
        self.assertEqual(get_client_ip(request), '203.0.113.9')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=2)
    def test_trusted_proxy_count_of_two(self):
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='1.2.3.4, 203.0.113.9, 10.0.0.1',
            REMOTE_ADDR='127.0.0.1',
        )
        self.assertEqual(get_client_ip(request), '203.0.113.9')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=2)
    def test_chain_shorter_than_proxy_count_falls_back(self):
        """A stripped or misconfigured header must not resolve to a client value."""
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='1.2.3.4',
            REMOTE_ADDR='198.51.100.7',
        )
        self.assertEqual(get_client_ip(request), '198.51.100.7')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=True)
    def test_malformed_forwarded_value_falls_back_to_remote_addr(self):
        request = self._make_request(
            HTTP_X_FORWARDED_FOR="10.0.0.1, ' OR 1=1--",
            REMOTE_ADDR='198.51.100.7',
        )
        self.assertEqual(get_client_ip(request), '198.51.100.7')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=True)
    def test_malformed_x_real_ip_falls_back_to_remote_addr(self):
        request = self._make_request(
            HTTP_X_REAL_IP='not-an-ip',
            REMOTE_ADDR='198.51.100.7',
        )
        self.assertEqual(get_client_ip(request), '198.51.100.7')

    def test_malformed_remote_addr_falls_back_to_localhost(self):
        request = self._make_request(REMOTE_ADDR='garbage')
        self.assertEqual(get_client_ip(request), '127.0.0.1')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=True)
    def test_x_real_ip(self):
        request = self._make_request(
            HTTP_X_REAL_IP='3.3.3.3',
            REMOTE_ADDR='127.0.0.1',
        )
        self.assertEqual(get_client_ip(request), '3.3.3.3')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=True)
    def test_x_forwarded_for_takes_priority_over_x_real_ip(self):
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='1.1.1.1',
            HTTP_X_REAL_IP='2.2.2.2',
            REMOTE_ADDR='127.0.0.1',
        )
        self.assertEqual(get_client_ip(request), '1.1.1.1')

    def test_fallback_to_default(self):
        request = self._make_request()
        # RequestFactory sets REMOTE_ADDR to 127.0.0.1 by default
        self.assertEqual(get_client_ip(request), '127.0.0.1')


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


# ------------------------------------------------------------------
# get_country_from_ip
# ------------------------------------------------------------------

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
        # Should be cached
        self.assertEqual(cache.get('geoip_country:8.8.4.4'), 'DE')

    @patch('nai_security.utils.get_geoip_reader')
    def test_lookup_exception_returns_none_and_caches(self, mock_get_reader):
        mock_reader = MagicMock()
        mock_reader.country.side_effect = Exception('GeoIP error')
        mock_get_reader.return_value = mock_reader

        result = get_country_from_ip('8.8.4.4')
        self.assertIsNone(result)
        self.assertEqual(cache.get('geoip_country:8.8.4.4'), '__NONE__')


# ------------------------------------------------------------------
# parse_user_agent
# ------------------------------------------------------------------

class ParseUserAgentTest(TestCase):

    def test_empty_string(self):
        result = parse_user_agent('')
        self.assertEqual(result['device_type'], 'unknown')
        self.assertEqual(result['browser'], '')
        self.assertEqual(result['os'], '')

    # Device type
    def test_desktop(self):
        ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0'
        self.assertEqual(parse_user_agent(ua)['device_type'], 'desktop')

    def test_mobile_android(self):
        ua = 'Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Mobile Chrome/120.0'
        self.assertEqual(parse_user_agent(ua)['device_type'], 'mobile')

    def test_mobile_iphone(self):
        ua = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) AppleWebKit/605.1.15'
        self.assertEqual(parse_user_agent(ua)['device_type'], 'mobile')

    def test_tablet_ipad(self):
        ua = 'Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15'
        self.assertEqual(parse_user_agent(ua)['device_type'], 'tablet')

    # Browser
    def test_chrome(self):
        ua = 'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36'
        self.assertEqual(parse_user_agent(ua)['browser'], 'Chrome')

    def test_firefox(self):
        ua = 'Mozilla/5.0 (Windows NT 10.0; rv:121.0) Gecko/20100101 Firefox/121.0'
        self.assertEqual(parse_user_agent(ua)['browser'], 'Firefox')

    def test_safari(self):
        ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Safari/605.1.15'
        self.assertEqual(parse_user_agent(ua)['browser'], 'Safari')

    def test_edge(self):
        ua = 'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Edg/120.0'
        self.assertEqual(parse_user_agent(ua)['browser'], 'Edge')

    def test_opera(self):
        ua = 'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 OPR/106.0'
        self.assertEqual(parse_user_agent(ua)['browser'], 'Opera')

    # OS
    def test_windows(self):
        ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        self.assertEqual(parse_user_agent(ua)['os'], 'Windows')

    def test_macos(self):
        ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15'
        self.assertEqual(parse_user_agent(ua)['os'], 'macOS')

    def test_linux(self):
        ua = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36'
        self.assertEqual(parse_user_agent(ua)['os'], 'Linux')

    def test_android_os(self):
        ua = 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Mobile'
        self.assertEqual(parse_user_agent(ua)['os'], 'Android')

    def test_ios(self):
        ua = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15'
        self.assertEqual(parse_user_agent(ua)['os'], 'iOS')


class DangerousPathTest(TestCase):

    def test_prefixes(self):
        for path in ('/.git/config', '/.env.local', '/phpinfo.php', '/server-status',
                     '/wp-config.php', '/web.config', '/id_rsa', '/.GIT/config'):
            self.assertTrue(is_dangerous_path(path), path)

    def test_safe_paths(self):
        for path in ('/', '', '/admin/', '/accounts/login/', '/api/v1/health/',
                     '/static/app.js', '/server-statusfoo'):
            self.assertFalse(is_dangerous_path(path), path)

    def test_normalization_defeats_equivalence_bypass(self):
        for path in ('//.git/config', '/./.git/config', '///.git',
                     '/foo/../.git/config', '/.well-known/../.git/config'):
            self.assertTrue(is_dangerous_path(path), path)

    def test_repeated_slashes_collapse_for_non_dot_prefixes(self):
        # posixpath.normpath preserves a leading '//', and the dot-segment rule
        # does not cover these — only the collapse does.
        for path in ('//server-status', '//server-info', '//phpinfo',
                     '//wp-config.php', '//web.config', '//id_rsa', '///phpinfo.php'):
            self.assertTrue(is_dangerous_path(path), path)

    def test_well_known_does_not_shelter_a_nested_dotfile(self):
        for path in ('/.well-known/.git/config', '/.well-known/.env',
                     '/.well-known/../.git/config'):
            self.assertTrue(is_dangerous_path(path), path)

    def test_any_dotfile_segment_is_dangerous(self):
        for path in ('/.ssh/id_rsa', '/.npmrc', '/.bash_history', '/.aws/credentials',
                     '/.idea/workspace.xml', '/.vscode/sftp.json', '/.gitlab-ci.yml',
                     '/.dockerignore', '/.htaccess', '/.svn/entries', '/.DS_Store'):
            self.assertTrue(is_dangerous_path(path), path)

    def test_backdoor_and_script_extensions(self):
        for path in ('/shell.php', '/c99.php', '/wso.php', '/cmd.jsp', '/backdoor.aspx',
                     '/x.php5', '/y.phtml', '/z.cgi'):
            self.assertTrue(is_dangerous_path(path), path)

    def test_backup_and_editor_leftovers(self):
        for path in ('/index.php.bak', '/settings.py.old', '/urls.py.swp', '/conf.orig',
                     '/data.save', '/scratch.tmp'):
            self.assertTrue(is_dangerous_path(path), path)

    def test_database_dumps_and_key_material(self):
        for path in ('/db.sql', '/app.sqlite3', '/data.db', '/server.key', '/cert.pem'):
            self.assertTrue(is_dangerous_path(path), path)

    def test_log_files(self):
        for path in ('/error.log', '/logs/django.log', '/var/debug.log'):
            self.assertTrue(is_dangerous_path(path), path)

    def test_root_level_archives_are_blocked(self):
        for path in ('/backup.zip', '/site.tar.gz', '/dump.tgz', '/old.7z'):
            self.assertTrue(is_dangerous_path(path), path)

    def test_nested_archives_are_ordinary_downloads(self):
        for path in ('/media/user/report.zip', '/downloads/manual.tar.gz',
                     '/exports/2026/data.zip'):
            self.assertFalse(is_dangerous_path(path), path)

    def test_suffix_rule_does_not_catch_lookalike_routes(self):
        for path in ('/blog/my-old-post/', '/catalog/', '/api/logs/', '/changelog',
                     '/static/app.css', '/keyboard/'):
            self.assertFalse(is_dangerous_path(path), path)

    def test_well_known_stays_reachable(self):
        self.assertFalse(is_dangerous_path('/.well-known'))
        self.assertFalse(is_dangerous_path('/.well-known/acme-challenge/token'))
