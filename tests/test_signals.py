from unittest.mock import patch

from django.test import TestCase

from nai_security.models import LoginHistory, SecurityLog, SecuritySettings
from tests._signals import LoginSignalBaseTest


class LoginHistoryCreationTest(LoginSignalBaseTest):
    @patch('nai_security.signals.get_country_from_ip', return_value='US')
    def test_login_creates_history_record(self, mock_geo):
        from nai_security.signals import log_successful_login

        request = self._make_request()
        log_successful_login(sender=None, request=request, user=self.user)

        self.assertEqual(LoginHistory.objects.filter(user=self.user).count(), 1)
        record = LoginHistory.objects.get(user=self.user)
        self.assertEqual(record.ip_address, '8.8.8.8')
        self.assertEqual(record.country_code, 'US')
        self.assertEqual(record.session_key, 'test-session-key')

    @patch('nai_security.signals.get_country_from_ip', return_value='US')
    def test_login_disabled_does_not_create_record(self, mock_geo):
        from nai_security.signals import log_successful_login

        settings = SecuritySettings.get_settings()
        settings.login_history_enabled = False
        settings.save()

        request = self._make_request()
        log_successful_login(sender=None, request=request, user=self.user)

        self.assertEqual(LoginHistory.objects.filter(user=self.user).count(), 0)


class LoginSignalErrorHandlingTest(LoginSignalBaseTest):
    @patch('nai_security.signals.get_country_from_ip', side_effect=Exception('boom'))
    def test_exception_does_not_propagate(self, mock_geo):
        from nai_security.signals import log_successful_login

        request = self._make_request()
        # Should not raise
        log_successful_login(sender=None, request=request, user=self.user)


class AxesLockoutSignalTest(TestCase):
    """django-axes can emit user_locked_out with request=None."""

    def test_logs_without_a_request(self):
        from nai_security.signals import handle_user_locked_out

        handle_user_locked_out(sender=None, request=None, username='someone', ip_address=None)

        log = SecurityLog.objects.get(action='AXES_LOCK')
        self.assertEqual(log.ip_address, '0.0.0.0')
        self.assertEqual(log.user_email, 'someone')

    def test_prefers_the_supplied_ip_over_the_request(self):
        from nai_security.signals import handle_user_locked_out

        handle_user_locked_out(sender=None, request=None, username='someone', ip_address='203.0.113.5')

        self.assertEqual(SecurityLog.objects.get(action='AXES_LOCK').ip_address, '203.0.113.5')
