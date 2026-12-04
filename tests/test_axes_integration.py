from datetime import timedelta
from unittest.mock import patch

from django.conf import settings as django_settings
from django.core.cache import cache
from django.test import RequestFactory, TestCase

from nai_security.handlers import axes_integration
from nai_security.handlers.axes_integration import (
    DynamicAxesHandler,
    get_dynamic_failure_limit,
    refresh_axes_from_db,
)
from nai_security.models import SecuritySettings


class DynamicFailureLimitTest(TestCase):
    """Test the dynamic failure limit callable."""

    def setUp(self):
        self.factory = RequestFactory()
        cache.clear()
        # Reset singleton to defaults
        SecuritySettings.objects.update_or_create(
            pk=1,
            defaults={
                'max_login_attempts': 5,
                'axes_cooloff_minutes': 0,
                'axes_attempt_expiry_enabled': False,
            },
        )
        self.settings = SecuritySettings.get_settings()

    def test_returns_default_from_settings(self):
        request = self.factory.get('/')
        self.assertEqual(get_dynamic_failure_limit(request), 5)

    def test_returns_custom_limit(self):
        self.settings.max_login_attempts = 10
        self.settings.save()
        request = self.factory.get('/')
        self.assertEqual(get_dynamic_failure_limit(request), 10)

    def test_fallback_on_exception(self):
        django_settings.AXES_FAILURE_LIMIT_DEFAULT = 7
        with patch(
            'nai_security.models.SecuritySettings.get_settings',
            side_effect=Exception('db error'),
        ):
            request = self.factory.get('/')
            self.assertEqual(get_dynamic_failure_limit(request), 7)


class DynamicAxesHandlerConfigTest(TestCase):
    """Test configure_dynamic_settings."""

    def test_configure_sets_callable(self):
        DynamicAxesHandler.configure_dynamic_settings()
        self.assertTrue(callable(django_settings.AXES_FAILURE_LIMIT))

    def test_configure_preserves_original_as_fallback(self):
        # Remove cached fallback so configure_dynamic_settings picks up new value
        if hasattr(django_settings, 'AXES_FAILURE_LIMIT_DEFAULT'):
            del django_settings.AXES_FAILURE_LIMIT_DEFAULT
        django_settings.AXES_FAILURE_LIMIT = 3
        DynamicAxesHandler.configure_dynamic_settings()
        self.assertEqual(django_settings.AXES_FAILURE_LIMIT_DEFAULT, 3)


class CooloffTimeTest(TestCase):
    """Test cooloff time propagation via SecuritySettings.save()."""

    def test_zero_cooloff_sets_none(self):
        s = SecuritySettings.get_settings()
        s.axes_cooloff_minutes = 0
        s.save()
        self.assertIsNone(django_settings.AXES_COOLOFF_TIME)

    def test_nonzero_cooloff_sets_timedelta(self):
        s = SecuritySettings.get_settings()
        s.axes_cooloff_minutes = 30
        s.save()
        self.assertEqual(django_settings.AXES_COOLOFF_TIME, timedelta(minutes=30))


class AttemptExpiryTest(TestCase):
    """Test attempt expiry propagation via SecuritySettings.save()."""

    def setUp(self):
        cache.clear()
        SecuritySettings.objects.update_or_create(
            pk=1,
            defaults={
                'max_login_attempts': 5,
                'axes_cooloff_minutes': 0,
                'axes_attempt_expiry_enabled': False,
            },
        )

    def test_default_disabled(self):
        s = SecuritySettings.get_settings()
        self.assertFalse(s.axes_attempt_expiry_enabled)

    def test_save_propagates_enabled(self):
        s = SecuritySettings.get_settings()
        s.axes_attempt_expiry_enabled = True
        s.save()
        self.assertTrue(django_settings.AXES_USE_ATTEMPT_EXPIRATION)

    def test_save_propagates_disabled(self):
        s = SecuritySettings.get_settings()
        s.axes_attempt_expiry_enabled = False
        s.save()
        self.assertFalse(django_settings.AXES_USE_ATTEMPT_EXPIRATION)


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
