from unittest.mock import patch

from axes.handlers.database import AxesDatabaseHandler
from django.core.cache import cache
from django.test import RequestFactory, TestCase

from nai_security.handlers.axes_integration import (
    DynamicAxesHandler,
)


class UnifiedWhitelistBypassTest(TestCase):
    """
    Regression tests for B1/B2/B3 from docs/audits/2026-05-06-nai-security-whitelist-audit.md:
    - B1: WhitelistedIP must bypass axes even with no/unknown credentials.
    - B2: WhitelistedUser bypasses axes only when exemption_type is 'lockout' or 'all'.
    - B3: User lookup must fall back to email when USERNAME_FIELD differs.
    """

    def setUp(self):
        from axes.models import AccessAttempt
        from django.contrib.auth import get_user_model

        from nai_security.models import WhitelistedIP, WhitelistedUser

        cache.clear()
        AccessAttempt.objects.all().delete()
        WhitelistedUser.objects.all().delete()
        WhitelistedIP.objects.all().delete()

        User = get_user_model()
        self.user = User.objects.create_user(
            username='admin1',
            email='x@gmail.com',
            password='pw',
        )
        self.factory = RequestFactory()
        self.handler = DynamicAxesHandler()

    def _request(self, body=None, remote_addr='203.0.113.10'):
        request = self.factory.post('/login/', body or {})
        request.META['REMOTE_ADDR'] = remote_addr
        request.axes_ip_address = remote_addr
        request.axes_user_agent = 'test'
        return request

    # ---- B1: IP whitelist bypasses axes lockout ----

    def test_whitelisted_ip_not_locked_when_credentials_missing(self):
        """B1: GET /login/ with no credentials from a whitelisted IP must not be locked."""
        from nai_security.models import WhitelistedIP

        WhitelistedIP.objects.create(ip_address='203.0.113.10', is_active=True)

        with patch.object(AxesDatabaseHandler, 'is_locked', return_value=True):
            result = self.handler.is_locked(self._request(), credentials=None)
        self.assertFalse(result, "Whitelisted IP must bypass axes when credentials are absent")

    def test_whitelisted_ip_not_locked_when_username_unknown(self):
        """B1: failed login from whitelisted IP with a non-existent username must not be locked."""
        from nai_security.models import WhitelistedIP

        WhitelistedIP.objects.create(ip_address='203.0.113.10', is_active=True)

        with patch.object(AxesDatabaseHandler, 'is_locked', return_value=True):
            result = self.handler.is_locked(
                self._request({'username': 'nobody'}),
                credentials={'username': 'nobody'},
            )
        self.assertFalse(result, "Whitelisted IP must bypass axes for unknown users too")

    # ---- B2: only a lockout-covering exemption_type bypasses axes ----

    def _locked_with(self, exemption_type, **row):
        from nai_security.models import WhitelistedUser

        WhitelistedUser.objects.create(user=self.user, exemption_type=exemption_type, is_active=True, **row)
        with patch.object(AxesDatabaseHandler, 'is_locked', return_value=True):
            return self.handler.is_locked(self._request({'username': 'admin1'}), credentials={'username': 'admin1'})

    def test_whitelisted_user_with_ip_block_exemption_still_locked_by_axes(self):
        self.assertTrue(self._locked_with('ip_block'), "exemption_type='ip_block' must NOT bypass axes lockout")

    def test_whitelisted_user_with_rate_limit_exemption_still_locked_by_axes(self):
        self.assertTrue(self._locked_with('rate_limit'), "exemption_type='rate_limit' must NOT bypass axes lockout")

    def test_whitelisted_user_with_geo_block_exemption_still_locked_by_axes(self):
        self.assertTrue(self._locked_with('geo_block'), "exemption_type='geo_block' must NOT bypass axes lockout")

    def test_whitelisted_user_with_lockout_exemption_not_locked_by_axes(self):
        self.assertFalse(self._locked_with('lockout'), "exemption_type='lockout' must bypass axes lockout")

    def test_whitelisted_user_with_expired_lockout_exemption_still_locked(self):
        from datetime import timedelta

        from django.utils import timezone

        expired = timezone.now() - timedelta(days=1)
        self.assertTrue(self._locked_with('lockout', expires_at=expired), "An expired lockout row grants nothing")

    # ---- B3: email fallback when USERNAME_FIELD='username' but form posts email ----

    def test_whitelist_resolves_user_by_email_fallback(self):
        """B3: form posts email='x@gmail.com' but USERNAME_FIELD='username' — must still match."""
        from nai_security.models import WhitelistedUser

        WhitelistedUser.objects.create(user=self.user, exemption_type='all', is_active=True)

        with patch.object(AxesDatabaseHandler, 'is_locked', return_value=True):
            result = self.handler.is_locked(
                self._request({'username': 'x@gmail.com'}),
                credentials={'username': 'x@gmail.com'},
            )
        self.assertFalse(
            result,
            "Whitelist lookup must fall back to email when login uses email-as-username",
        )
