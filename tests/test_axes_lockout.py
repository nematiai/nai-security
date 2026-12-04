from django.conf import settings as django_settings
from django.core.cache import cache
from django.test import RequestFactory, TestCase, override_settings

from nai_security.handlers.axes_integration import (
    DynamicAxesHandler,
)


class AxesClientIpTest(TestCase):
    """axes must key lockouts on the IP the rest of the package resolves. Keyed on
    raw REMOTE_ADDR, five failures behind the documented reverse proxy lock the
    proxy — every user at once — and never lock the attacker."""

    def test_configure_points_axes_at_our_resolver(self):
        DynamicAxesHandler.configure_dynamic_settings()
        self.assertEqual(
            django_settings.AXES_CLIENT_IP_CALLABLE,
            'nai_security.utils.get_client_ip',
        )

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=1)
    def test_axes_resolves_the_forwarded_client_not_the_proxy(self):
        from axes.helpers import get_client_ip_address

        DynamicAxesHandler.configure_dynamic_settings()
        request = RequestFactory().post('/login/')
        request.META.update(
            REMOTE_ADDR='127.0.0.1',
            HTTP_X_FORWARDED_FOR='1.2.3.4, 203.0.113.9',
        )
        self.assertEqual(get_client_ip_address(request), '203.0.113.9')


@override_settings(
    AXES_LOCKOUT_PARAMETERS=['ip_address'],
    AXES_FAILURE_LIMIT=5,
    AXES_COOLOFF_TIME=None,
)
class RealLockoutBypassTest(TestCase):
    """
    End-to-end smoke test: uses REAL AccessAttempt rows + REAL axes lockout calculation
    (no mocking of super().is_locked). Proves the override flips a genuine lockout
    decision, not just a stubbed one.

    Configured with AXES_LOCKOUT_PARAMETERS=['ip_address'] so a single high-failure
    row at our test IP is sufficient to trigger axes' real lockout logic.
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

        # Real lockout state at IP 203.0.113.10
        AccessAttempt.objects.create(
            username='x@gmail.com',
            ip_address='203.0.113.10',
            user_agent='smoke',
            failures_since_start=10,
        )

    def _req(self, body=None, ip='203.0.113.10'):
        r = self.factory.post('/login/', body or {})
        r.META['REMOTE_ADDR'] = ip
        r.axes_ip_address = ip
        r.axes_user_agent = 'smoke'
        return r

    def test_negative_control_no_whitelist_is_actually_locked(self):
        """Sanity: without a whitelist, axes' real logic must report the IP as locked.
        Proves the test setup actually triggers lockout — otherwise the positive
        cases below could be passing for the wrong reason."""
        result = self.handler.is_locked(
            self._req({'username': 'x@gmail.com'}),
            credentials={'username': 'x@gmail.com'},
        )
        self.assertTrue(
            result,
            "Without whitelist, axes must report locked — if this fails the test "
            "setup is wrong and the positive cases prove nothing.",
        )

    def test_real_lockout_bypassed_by_ip_whitelist(self):
        """B1 end-to-end: WhitelistedIP must flip a real axes lockout decision."""
        from nai_security.models import WhitelistedIP

        WhitelistedIP.objects.create(ip_address='203.0.113.10', is_active=True)

        result = self.handler.is_locked(self._req(), credentials=None)
        self.assertFalse(result, "WhitelistedIP must override real axes lockout")

    def test_real_lockout_not_bypassed_by_user_whitelist_ip_block_exemption(self):
        """B2 end-to-end: exemption_type='ip_block' must NOT flip a real axes lockout."""
        from nai_security.models import WhitelistedUser

        WhitelistedUser.objects.create(user=self.user, exemption_type='ip_block', is_active=True)
        creds = {'username': 'x@gmail.com'}
        self.assertTrue(self.handler.is_locked(self._req(creds), credentials=creds))

    def test_real_lockout_bypassed_by_user_whitelist_lockout_exemption(self):
        """B2 end-to-end: exemption_type='lockout' flips a real axes lockout."""
        from nai_security.models import WhitelistedUser

        WhitelistedUser.objects.create(user=self.user, exemption_type='lockout', is_active=True)
        creds = {'username': 'x@gmail.com'}
        self.assertFalse(self.handler.is_locked(self._req(creds), credentials=creds))

    def test_real_lockout_bypassed_by_email_login_whitelist(self):
        """B3 end-to-end: email-as-login resolves to whitelisted user, real axes lockout flipped."""
        from nai_security.models import WhitelistedUser

        WhitelistedUser.objects.create(
            user=self.user,
            exemption_type='all',
            is_active=True,
        )
        result = self.handler.is_locked(
            self._req({'username': 'x@gmail.com'}),
            credentials={'username': 'x@gmail.com'},
        )
        self.assertFalse(
            result,
            "Email-resolved whitelist must override real axes lockout",
        )
