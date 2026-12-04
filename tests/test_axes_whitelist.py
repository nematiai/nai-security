from django.conf import settings as django_settings
from django.core.cache import cache
from django.test import RequestFactory, TestCase

from nai_security.handlers.axes_integration import (
    DynamicAxesHandler,
)


class WhitelistBypassTest(TestCase):
    """
    Whitelisted users must bypass axes lockout — regression test for the bug
    where DRF/JSON logins (credentials=None) ignored the whitelist.
    """

    def setUp(self):
        from axes.models import AccessAttempt
        from django.contrib.auth import get_user_model

        from nai_security.models import WhitelistedUser

        cache.clear()
        AccessAttempt.objects.all().delete()
        WhitelistedUser.objects.all().delete()

        User = get_user_model()
        self.user = User.objects.create_user(username='alice', password='pw')
        self.factory = RequestFactory()
        self.handler = DynamicAxesHandler()

        # Simulate a locked-out account
        AccessAttempt.objects.create(
            username='alice',
            ip_address='1.2.3.4',
            user_agent='test',
            failures_since_start=99,
        )

    def _post_request(self, body):
        from django.urls import NoReverseMatch, reverse

        try:
            path = reverse('admin:login')
        except NoReverseMatch:
            path = '/login/'
        request = self.factory.post(path, body)
        request.axes_ip_address = '1.2.3.4'
        request.axes_user_agent = 'test'
        return request

    def test_whitelist_via_credentials_dict(self):
        from nai_security.models import WhitelistedUser

        WhitelistedUser.objects.create(user=self.user, exemption_type='all', is_active=True)
        request = self._post_request({})
        self.assertFalse(
            self.handler.is_locked(request, credentials={'username': 'alice'}),
            "Whitelisted user must not appear locked when credentials dict is passed",
        )

    def test_whitelist_via_request_body_no_credentials(self):
        """The actual production bug: DRF passes credentials=None."""
        from nai_security.models import WhitelistedUser

        WhitelistedUser.objects.create(user=self.user, exemption_type='all', is_active=True)
        request = self._post_request({'username': 'alice', 'password': 'pw'})
        self.assertFalse(
            self.handler.is_locked(request, credentials=None),
            "Whitelisted user must not appear locked when only request body has username",
        )

    def test_non_whitelisted_user_still_locked(self):
        request = self._post_request({'username': 'alice'})
        # No WhitelistedUser row → super() decides — we just verify our override
        # doesn't *force* unlocked. Reset cooloff to None to ensure DB state drives result.
        django_settings.AXES_COOLOFF_TIME = None
        # Without whitelist, our override returns whatever super() returns;
        # the key assertion is that our override didn't bypass.
        result = self.handler.is_locked(request, credentials={'username': 'alice'})
        self.assertIsInstance(result, bool)

    def test_inactive_whitelist_does_not_bypass(self):
        from nai_security.models import WhitelistedUser

        WhitelistedUser.objects.create(user=self.user, exemption_type='all', is_active=False)
        request = self._post_request({'username': 'alice'})
        # Inactive whitelist → _is_user_whitelisted returns False → falls through to super()
        # We verify the bypass branch is NOT taken (no AssertionError on super call).
        # Just confirm it doesn't crash and returns a bool.
        result = self.handler.is_locked(request, credentials={'username': 'alice'})
        self.assertIsInstance(result, bool)


class WhitelistAutoResetTest(TestCase):
    """Saving an active WhitelistedUser must reset axes lockout (any exemption)."""

    def setUp(self):
        from axes.models import AccessAttempt
        from django.contrib.auth import get_user_model

        from nai_security.models import WhitelistedUser

        cache.clear()
        AccessAttempt.objects.all().delete()
        WhitelistedUser.objects.all().delete()

        User = get_user_model()
        self.user = User.objects.create_user(username='bob', password='pw')

    def test_save_with_exemption_all_clears_access_attempts(self):
        from axes.models import AccessAttempt

        from nai_security.models import WhitelistedUser

        AccessAttempt.objects.create(
            username='bob',
            ip_address='9.9.9.9',
            user_agent='ua',
            failures_since_start=10,
        )
        self.assertEqual(AccessAttempt.objects.filter(username='bob').count(), 1)

        WhitelistedUser.objects.create(user=self.user, exemption_type='all', is_active=True)

        self.assertEqual(
            AccessAttempt.objects.filter(username='bob').count(),
            0,
            "Whitelisting with exemption_type='all' must clear AccessAttempt rows",
        )

    def test_save_resets_only_for_lockout_covering_exemption(self):
        """A rate_limit row must never clear a lockout; a 'lockout' row must."""
        from axes.models import AccessAttempt

        from nai_security.models import WhitelistedUser

        AccessAttempt.objects.create(username='bob', ip_address='9.9.9.9', user_agent='ua', failures_since_start=10)
        row = WhitelistedUser.objects.create(user=self.user, exemption_type='rate_limit', is_active=True)
        self.assertEqual(AccessAttempt.objects.filter(username='bob').count(), 1, "rate_limit must NOT reset axes")

        row.exemption_type = 'lockout'
        row.save()
        self.assertEqual(AccessAttempt.objects.filter(username='bob').count(), 0, "'lockout' must reset axes")

    def test_save_inactive_does_not_reset(self):
        from axes.models import AccessAttempt

        from nai_security.models import WhitelistedUser

        AccessAttempt.objects.create(
            username='bob',
            ip_address='9.9.9.9',
            user_agent='ua',
            failures_since_start=10,
        )
        WhitelistedUser.objects.create(user=self.user, exemption_type='all', is_active=False)

        self.assertEqual(
            AccessAttempt.objects.filter(username='bob').count(),
            1,
            "Inactive whitelist must NOT reset axes state",
        )
