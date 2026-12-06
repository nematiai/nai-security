from unittest.mock import patch

from nai_security.models import LoginHistory, SecurityLog, SecuritySettings
from tests._signals import LoginSignalBaseTest


class SuspiciousLoginDetectionTest(LoginSignalBaseTest):
    @patch('nai_security.signals.get_country_from_ip', return_value='JP')
    def test_new_country_flagged_suspicious(self, mock_geo):
        from nai_security.signals import log_successful_login

        request = self._make_request()
        log_successful_login(sender=None, request=request, user=self.user)

        record = LoginHistory.objects.get(user=self.user)
        self.assertTrue(record.is_suspicious)
        self.assertIn('New country', record.suspicious_reason)

    @patch('nai_security.signals.get_country_from_ip', return_value='US')
    def test_known_country_not_suspicious(self, mock_geo):
        from nai_security.signals import log_successful_login

        # First login from US — new country, suspicious
        LoginHistory.objects.create(user=self.user, ip_address='1.1.1.1', country_code='US')

        request = self._make_request()
        log_successful_login(sender=None, request=request, user=self.user)

        record = LoginHistory.objects.filter(user=self.user).order_by('-created_at').first()
        self.assertFalse(record.is_suspicious)

    @patch('nai_security.signals.get_country_from_ip', return_value='US')
    def test_new_ip_flagged_when_enabled(self, mock_geo):
        from nai_security.signals import log_successful_login

        settings = SecuritySettings.get_settings()
        settings.alert_on_new_ip = True
        settings.alert_on_new_country = False
        settings.save()

        # Existing history from different IP
        LoginHistory.objects.create(user=self.user, ip_address='1.1.1.1', country_code='US')

        request = self._make_request(ip='8.8.8.8')
        log_successful_login(sender=None, request=request, user=self.user)

        record = LoginHistory.objects.filter(user=self.user).order_by('-created_at').first()
        self.assertTrue(record.is_suspicious)
        self.assertIn('New IP', record.suspicious_reason)

    @patch('nai_security.signals.get_country_from_ip', return_value='JP')
    def test_suspicious_login_creates_security_log(self, mock_geo):
        from nai_security.signals import log_successful_login

        request = self._make_request()
        log_successful_login(sender=None, request=request, user=self.user)

        self.assertTrue(SecurityLog.objects.filter(action='SUSPICIOUS_LOGIN').exists())

    @patch('nai_security.signals.get_country_from_ip', return_value='US')
    def test_multi_country_flagged(self, mock_geo):

        from nai_security.signals import log_successful_login

        settings = SecuritySettings.get_settings()
        settings.alert_on_new_country = False
        settings.max_countries_per_day = 3
        settings.save()

        # Create logins from 3 different countries today
        for code in ['GB', 'DE', 'FR']:
            LoginHistory.objects.create(
                user=self.user,
                ip_address='1.1.1.1',
                country_code=code,
            )

        request = self._make_request()
        log_successful_login(sender=None, request=request, user=self.user)

        record = LoginHistory.objects.filter(user=self.user).order_by('-created_at').first()
        self.assertTrue(record.is_suspicious)
        self.assertIn('Multiple countries', record.suspicious_reason)
