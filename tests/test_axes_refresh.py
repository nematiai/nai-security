from datetime import timedelta
from unittest.mock import patch

from django.conf import settings as django_settings
from django.core.cache import cache
from django.test import RequestFactory, TestCase

from nai_security.handlers import axes_integration
from nai_security.handlers.axes_integration import DynamicAxesHandler, refresh_axes_from_db
from nai_security.models import SecuritySettings


class StaleWorkerAxesSettingsTest(TestCase):
    """Other gunicorn workers must pick up admin changes on the next request."""

    def setUp(self):
        cache.clear()
        SecuritySettings.objects.update_or_create(
            pk=1,
            defaults={
                'max_login_attempts': 5,
                'axes_cooloff_minutes': 15,
                'axes_attempt_expiry_enabled': True,
            },
        )
        cache.delete('security_settings')

    def test_refresh_overwrites_stale_process_settings(self):
        django_settings.AXES_COOLOFF_TIME = timedelta(minutes=99)
        django_settings.AXES_USE_ATTEMPT_EXPIRATION = False
        refresh_axes_from_db()
        self.assertEqual(django_settings.AXES_COOLOFF_TIME, timedelta(minutes=15))
        self.assertTrue(django_settings.AXES_USE_ATTEMPT_EXPIRATION)

    def test_is_locked_refreshes_stale_process_settings(self):
        from django.utils import timezone

        django_settings.AXES_COOLOFF_TIME = timedelta(minutes=99)
        django_settings.AXES_USE_ATTEMPT_EXPIRATION = False
        handler = DynamicAxesHandler()
        request = RequestFactory().post('/login/')
        request.axes_ip_address = '1.2.3.4'
        request.axes_user_agent = 't'
        request.axes_attempt_time = timezone.now()
        handler.is_locked(request, credentials={'username': 'nobody'})
        self.assertEqual(django_settings.AXES_COOLOFF_TIME, timedelta(minutes=15))
        self.assertTrue(django_settings.AXES_USE_ATTEMPT_EXPIRATION)


class RefreshFailureVisibilityTest(TestCase):
    """except Exception: pass ran on every is_allowed / is_locked / login failure, so
    an admin's cooloff or limit change could fail with workers on stale values."""

    LOGGER = 'nai_security.handlers.axes_integration'

    def setUp(self):
        axes_integration._last_refresh_error_at = float('-inf')

    def _broken(self):
        return patch(
            'nai_security.models.SecuritySettings.get_settings',
            side_effect=Exception('db down'),
        )

    def test_a_refresh_failure_is_logged_and_never_raised(self):
        with self._broken(), self.assertLogs(self.LOGGER, 'ERROR') as logs:
            refresh_axes_from_db()
        self.assertIn('AXES_SETTINGS_REFRESH_FAILED', logs.output[0])

    def test_repeated_failures_are_throttled_to_one_line(self):
        """It runs per auth request: logging each failure floods, raising would turn
        a database blip into a login outage."""
        with self._broken(), self.assertLogs(self.LOGGER, 'ERROR') as logs:
            for _ in range(5):
                refresh_axes_from_db()
        self.assertEqual(len(logs.output), 1)

    def test_startup_refresh_is_quiet_before_the_first_migrate(self):
        """The first request can precede the first migrate; a missing table there is
        the normal bootstrap state, not a fault worth a traceback."""
        with self._broken(), self.assertNoLogs(self.LOGGER, 'ERROR'):
            refresh_axes_from_db(startup=True)
