from django.contrib.auth import get_user_model
from django.test import TestCase

from nai_security.models import (
    LoginHistory,
    SecurityLog,
    SecuritySettings,
)

User = get_user_model()


class SecuritySettingsTest(TestCase):
    def test_singleton(self):
        s1 = SecuritySettings.get_settings()
        s2 = SecuritySettings.get_settings()
        self.assertEqual(s1.pk, s2.pk)
        self.assertEqual(s1.pk, 1)

    def test_defaults(self):
        s = SecuritySettings.get_settings()
        self.assertEqual(s.max_login_attempts, 5)
        self.assertTrue(s.ip_blocking_enabled)

    def test_axes_defaults(self):
        s = SecuritySettings.get_settings()
        self.assertEqual(s.axes_cooloff_minutes, 0)
        self.assertFalse(s.axes_attempt_expiry_enabled)

    def test_clean_attempt_expiry_requires_cooloff(self):
        from django.core.exceptions import ValidationError

        s = SecuritySettings.get_settings()
        s.axes_attempt_expiry_enabled = True
        s.axes_cooloff_minutes = 0
        with self.assertRaises(ValidationError) as ctx:
            s.full_clean()
        self.assertIn('axes_attempt_expiry_enabled', ctx.exception.message_dict)

    def test_clean_attempt_expiry_with_cooloff_passes(self):
        s = SecuritySettings.get_settings()
        s.axes_attempt_expiry_enabled = True
        s.axes_cooloff_minutes = 30
        s.full_clean()  # Should not raise


class SecurityLogTest(TestCase):
    def test_log_event(self):
        log = SecurityLog.log_event(
            ip_address='1.2.3.4',
            action='IP_BLOCK',
            path='/test/',
            country_code='US',
        )
        self.assertEqual(log.severity, 'high')
        self.assertEqual(log.action, 'IP_BLOCK')

    def test_log_event_normalizes_none_country(self):
        """Callers pass request.country_code straight through, and GeoIP returns
        None whenever it cannot resolve the IP. country_code is NOT NULL."""
        log = SecurityLog.log_event(
            ip_address='1.2.3.4',
            action='AXES_LOCK',
            path='/login/',
            country_code=None,
        )
        log.refresh_from_db()
        self.assertEqual(log.country_code, '')


class LoginHistoryTest(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='testuser', password='pass')

    def test_new_country(self):
        self.assertTrue(LoginHistory.is_new_country(self.user, 'US'))
        LoginHistory.objects.create(user=self.user, ip_address='1.1.1.1', country_code='US')
        self.assertFalse(LoginHistory.is_new_country(self.user, 'US'))
        self.assertTrue(LoginHistory.is_new_country(self.user, 'GB'))

    def test_new_ip(self):
        self.assertTrue(LoginHistory.is_new_ip(self.user, '1.1.1.1'))
        LoginHistory.objects.create(user=self.user, ip_address='1.1.1.1', country_code='US')
        self.assertFalse(LoginHistory.is_new_ip(self.user, '1.1.1.1'))


class DefaultBadBotListTest(TestCase):
    def test_does_not_block_common_http_clients(self):
        from nai_security.services.sync_services import BadBotSync

        patterns = {row[0] for row in BadBotSync.DEFAULT_BAD_BOTS}
        for footgun in ('python-requests', 'curl/', 'wget/', 'Go-http-client'):
            self.assertNotIn(footgun, patterns)
