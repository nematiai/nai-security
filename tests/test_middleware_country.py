from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.cache import cache

from nai_security.models import (
    AllowedCountry,
    BlockedCountry,
    BlockedIP,
    SecurityLog,
    SecuritySettings,
    WhitelistedIP,
    WhitelistedUser,
)

User = get_user_model()
from tests._middleware_base import SecurityMiddlewareBaseTest


def _enable_whitelist_mode():
    row = SecuritySettings.get_settings()
    row.country_whitelist_mode = True
    row.save()
    cache.clear()


# ------------------------------------------------------------------
# Country blocking
# ------------------------------------------------------------------


class CountryBlockTest(SecurityMiddlewareBaseTest):
    @patch('nai_security.middleware.security.get_country_from_ip', return_value='CN')
    def test_blocked_country(self, mock_geo):
        BlockedCountry.objects.create(code='CN', name='China')
        request = self._make_request()
        self.assertEqual(self.middleware(request).status_code, 403)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value='US')
    def test_non_blocked_country_passes(self, mock_geo):
        BlockedCountry.objects.create(code='CN', name='China')
        request = self._make_request()
        self.assertEqual(self.middleware(request).status_code, 200)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value='US')
    def test_whitelist_mode_allowed_country(self, mock_geo):
        _enable_whitelist_mode()
        AllowedCountry.objects.create(code='US', name='United States')
        request = self._make_request()
        self.assertEqual(self.middleware(request).status_code, 200)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value='RU')
    def test_whitelist_mode_disallowed_country(self, mock_geo):
        _enable_whitelist_mode()
        AllowedCountry.objects.create(code='US', name='United States')
        request = self._make_request()
        self.assertEqual(self.middleware(request).status_code, 403)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value='CN')
    def test_country_blocking_disabled(self, mock_geo):
        settings = SecuritySettings.get_settings()
        settings.country_blocking_enabled = False
        settings.save()
        cache.clear()
        BlockedCountry.objects.create(code='CN', name='China')
        request = self._make_request()
        self.assertEqual(self.middleware(request).status_code, 200)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value='CN')
    def test_country_block_logs_event(self, mock_geo):
        BlockedCountry.objects.create(code='CN', name='China')
        request = self._make_request()
        self.middleware(request)
        self.assertTrue(SecurityLog.objects.filter(action='COUNTRY_BLOCK').exists())

    @patch('nai_security.middleware.security.get_country_from_ip', return_value=None)
    def test_whitelist_mode_fails_closed_without_geoip(self, mock_geo):
        """No GeoIP database means no country can be proven allowed."""
        _enable_whitelist_mode()
        AllowedCountry.objects.create(code='US', name='United States')
        request = self._make_request()
        self.assertEqual(self.middleware(request).status_code, 403)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value=None)
    def test_whitelist_mode_fail_closed_logs_event(self, mock_geo):
        _enable_whitelist_mode()
        AllowedCountry.objects.create(code='US', name='United States')
        self.middleware(self._make_request())
        self.assertTrue(SecurityLog.objects.filter(action='COUNTRY_WHITELIST_BLOCK').exists())

    @patch('nai_security.middleware.security.get_country_from_ip', return_value=None)
    def test_blocklist_mode_fails_closed_without_geoip(self, mock_geo):
        """An unresolvable country cannot be checked against the blocklist, so
        deleting the .mmdb used to lift every country block."""
        BlockedCountry.objects.create(code='CN', name='China')
        self.assertEqual(self.middleware(self._make_request()).status_code, 403)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value=None)
    def test_blocklist_fail_closed_logs_a_blank_country(self, mock_geo):
        """action=COUNTRY_BLOCK with country_code='' is the fail-closed denial."""
        BlockedCountry.objects.create(code='CN', name='China')
        self.middleware(self._make_request())
        self.assertTrue(SecurityLog.objects.filter(action='COUNTRY_BLOCK', country_code='').exists())

    @patch('nai_security.middleware.security.get_country_from_ip', return_value=None)
    def test_empty_blocklist_without_geoip_still_passes(self, mock_geo):
        """Nothing is blocked, so there is nothing to fail closed on — a default
        install with no GeoIP database must not 403 every request."""
        self.assertEqual(self.middleware(self._make_request()).status_code, 200)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value=None)
    def test_whitelisted_ip_survives_the_fail_closed_blocklist(self, mock_geo):
        """Same escape hatch as whitelist mode: an operator locked out by a missing
        .mmdb gets back in through WhitelistedIP."""
        BlockedCountry.objects.create(code='CN', name='China')
        WhitelistedIP.objects.create(ip_address='8.8.8.8')
        self.assertEqual(self.middleware(self._make_request()).status_code, 200)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value=None)
    def test_first_blocked_country_invalidates_the_fail_closed_cache(self, mock_geo):
        self.assertEqual(self.middleware(self._make_request()).status_code, 200)
        BlockedCountry.objects.create(code='CN', name='China')
        self.assertEqual(self.middleware(self._make_request()).status_code, 403)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value=None)
    def test_unresolved_country_is_not_written_as_null(self, mock_geo):
        """request.country_code is None in production; it must not reach the NOT NULL column."""
        BlockedIP.objects.create(ip_address='8.8.8.8', reason='test')
        self.middleware(self._make_request())
        log = SecurityLog.objects.get(action='IP_BLOCK')
        self.assertEqual(log.country_code, '')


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
