from unittest.mock import patch

from nai_security.models import AllowedCountry, SecurityLog, WhitelistedIP, WhitelistedUser
from tests._country import _enable_whitelist_mode
from tests._middleware_base import SecurityMiddlewareBaseTest, User


class EmptyAllowlistTest(SecurityMiddlewareBaseTest):
    """Allowlist mode with zero rows is a lockdown, not a no-op. Same shape as the
    missing-.mmdb lockout, with the same three escapes."""

    @patch('nai_security.middleware.security.get_country_from_ip', return_value='US')
    def test_empty_allowlist_denies_every_country(self, mock_geo):
        _enable_whitelist_mode()
        self.assertEqual(self.middleware(self._make_request()).status_code, 403)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value='US')
    def test_empty_allowlist_denies_admin_too(self, mock_geo):
        _enable_whitelist_mode()
        self.assertEqual(self.middleware(self._make_request(path='/admin/')).status_code, 403)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value='US')
    def test_empty_allowlist_logs_the_denial(self, mock_geo):
        _enable_whitelist_mode()
        self.middleware(self._make_request())
        self.assertTrue(SecurityLog.objects.filter(action='COUNTRY_WHITELIST_BLOCK').exists())

    @patch('nai_security.middleware.security.get_country_from_ip', return_value='US')
    def test_whitelisted_ip_escapes_the_empty_allowlist(self, mock_geo):
        _enable_whitelist_mode()
        WhitelistedIP.objects.create(ip_address='8.8.8.8')
        self.assertEqual(self.middleware(self._make_request()).status_code, 200)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value='US')
    def test_geo_exempt_user_escapes_the_empty_allowlist(self, mock_geo):
        _enable_whitelist_mode()
        user = User.objects.create_user(username='geoexempt', password='pass')
        WhitelistedUser.objects.create(user=user, exemption_type='geo_block')
        self.assertEqual(self.middleware(self._make_request(user=user)).status_code, 200)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value='US')
    def test_loopback_escapes_the_empty_allowlist(self, mock_geo):
        _enable_whitelist_mode()
        self.assertEqual(self.middleware(self._make_request(ip='127.0.0.1')).status_code, 200)


class AllowedCountryCacheTest(SecurityMiddlewareBaseTest):
    @patch('nai_security.middleware.security.get_country_from_ip', return_value='CN')
    def test_adding_the_first_row_invalidates_the_cached_empty_allowlist(self, mock_geo):
        """Adding the first row invalidated only that country's key, so every
        country seen in the previous 5 minutes kept its cached verdict."""
        _enable_whitelist_mode()
        self.assertEqual(self.middleware(self._make_request()).status_code, 403)

        AllowedCountry.objects.create(code='CN')
        self.assertEqual(self.middleware(self._make_request()).status_code, 200)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value='CN')
    def test_removing_the_last_row_also_invalidates(self, mock_geo):
        _enable_whitelist_mode()
        allowed = AllowedCountry.objects.create(code='CN')
        self.assertEqual(self.middleware(self._make_request()).status_code, 200)

        allowed.delete()
        self.assertEqual(self.middleware(self._make_request()).status_code, 403)
