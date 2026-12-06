import importlib.util
from unittest import mock

from django.core.cache import cache
from django.test import TestCase

from nai_security.models import BlockedDomain, SecurityLog, SecuritySettings
from nai_security.signup import VelocityDecision, check_signup_velocity, record_signup_attempt
from tests._v240 import cache_down

IP = '203.0.113.7'
ALLOW, CAPTCHA, BLOCK = VelocityDecision.ALLOW, VelocityDecision.CAPTCHA, VelocityDecision.BLOCK
HAVE_PSL = importlib.util.find_spec('publicsuffixlist') is not None


def configure(**fields):
    SecuritySettings.objects.update_or_create(pk=1, defaults={'signup_velocity_enabled': True, **fields})


def signups(n, email='new.user@spam-domain.io', ip=IP, success=True):
    for _ in range(n):
        record_signup_attempt(email, ip, success)


class SignupVelocityTest(TestCase):
    def setUp(self):
        cache.clear()
        configure(signup_global_limit=0, signup_domain_limit=0)

    def test_off_by_default(self):
        SecuritySettings.objects.update_or_create(pk=1, defaults={'signup_velocity_enabled': False})
        signups(50)
        self.assertEqual(check_signup_velocity('a@spam-domain.io', IP), ALLOW)
        self.assertFalse(SecurityLog.objects.exists())

    def test_the_global_limit_counts_every_ip_and_domain(self):
        configure(signup_global_limit=3)
        for n, ip in enumerate(('198.51.100.1', '192.0.2.2', '203.0.113.3')):
            record_signup_attempt(f'u{n}@d{n}.io', ip, n % 2 == 0)
        self.assertEqual(check_signup_velocity('fresh@other.io', '198.51.100.9'), CAPTCHA)

    def test_the_domain_limit_trips_only_that_domain(self):
        configure(signup_domain_limit=2)
        signups(2, 'a@Spam-Domain.IO.')
        self.assertEqual(check_signup_velocity('b@spam-domain.io', IP), CAPTCHA)
        self.assertEqual(check_signup_velocity('b@fine.io', IP), ALLOW)

    def test_block_action(self):
        configure(signup_domain_limit=1, signup_velocity_action='block')
        signups(1)
        self.assertEqual(check_signup_velocity('b@spam-domain.io', IP), BLOCK)

    def test_an_allowlisted_provider_is_never_domain_limited_or_blocked(self):
        configure(signup_domain_limit=1, signup_auto_block_domain=True)
        signups(5, 'x@Gmail.com')
        self.assertEqual(check_signup_velocity('y@gmail.com', IP), ALLOW)
        self.assertFalse(BlockedDomain.objects.exists())

    def test_an_allowlisted_provider_still_counts_globally(self):
        configure(signup_global_limit=2)
        signups(2, 'x@gmail.com')
        self.assertEqual(check_signup_velocity('z@gmail.com', IP), CAPTCHA)

    def test_a_trip_logs_the_domain_never_the_address(self):
        configure(signup_domain_limit=1)
        signups(1)
        with mock.patch('nai_security.signup.velocity.send_alert') as alert:
            for _ in range(3):
                check_signup_velocity('new.user@spam-domain.io', IP)
        rows = SecurityLog.objects.filter(action='SIGNUP_VELOCITY')
        self.assertEqual(rows.count(), 3)
        self.assertEqual({(r.ip_address, r.user_email) for r in rows}, {(IP, '')})
        self.assertIn('domain=spam-domain.io', rows[0].details)
        alert.assert_called_once()
        for text in (rows[0].details, *alert.call_args.args):
            self.assertNotIn('new.user', text)

    def test_a_burst_across_a_window_boundary_still_trips(self):
        configure(signup_domain_limit=4, signup_domain_window_minutes=60)
        with mock.patch('nai_security.signup.velocity.time') as clock:
            clock.time.return_value = 3600 * 1000 - 10
            signups(3)
            clock.time.return_value = 3600 * 1000 + 10
            signups(2)
            self.assertEqual(check_signup_velocity('b@spam-domain.io', IP), CAPTCHA)

    def test_a_cache_outage_allows(self):
        configure(signup_global_limit=1, signup_domain_limit=1)
        with cache_down():
            signups(3)
            self.assertEqual(check_signup_velocity('b@spam-domain.io', IP), ALLOW)

    def test_an_attempt_without_an_ip_still_counts_toward_every_scope(self):
        configure(signup_global_limit=100, signup_domain_limit=1)
        signups(3, ip=None)
        self.assertEqual(check_signup_velocity('b@spam-domain.io', IP), CAPTCHA)

    def test_an_address_without_a_domain_skips_the_domain_limit(self):
        configure(signup_domain_limit=1)
        signups(3, 'not-an-email')
        self.assertEqual(check_signup_velocity('not-an-email', IP), ALLOW)

    def test_a_bad_ip_still_returns_the_decision(self):
        configure(signup_domain_limit=1)
        signups(1)
        with mock.patch('nai_security.signup.velocity.send_alert') as alert:
            self.assertEqual(check_signup_velocity('b@spam-domain.io', 'not-an-ip'), CAPTCHA)
        self.assertFalse(SecurityLog.objects.exists())
        alert.assert_called_once()


class SignupAdminTest(TestCase):
    def assert_fields_shown(self, *fields):
        from django.contrib.auth import get_user_model

        admin = get_user_model().objects.create_superuser('root', 'root@example.org', 'pw')
        self.client.force_login(admin)
        SecuritySettings.objects.update_or_create(pk=1, defaults={})
        response = self.client.get('/admin/nai_security/securitysettings/1/change/')
        self.assertEqual(response.status_code, 200)
        for field in fields:
            self.assertContains(response, f'name="{field}"')

    def test_the_settings_page_shows_the_signup_fields(self):
        self.assert_fields_shown(
            'signup_velocity_enabled',
            'signup_domain_allowlist',
            'signup_auto_block_domain',
            'signup_auto_block_min_ips',
        )

    def test_the_settings_page_shows_the_captcha_and_domain_fields(self):
        self.assert_fields_shown(
            'captcha_enabled', 'captcha_mode', 'captcha_fail_open', 'reject_reserved_domains', 'mx_check_enabled'
        )
