from datetime import timedelta

from django.apps import apps
from django.conf import settings as django_settings
from django.core.cache import cache
from django.core.signals import request_started
from django.test import TestCase, override_settings

from nai_security.apps import AXES_FIRST_REQUEST_UID
from nai_security.models import SecuritySettings


@override_settings(AXES_COOLOFF_TIME=None, AXES_USE_ATTEMPT_EXPIRATION=False)
class AxesStartupTest(TestCase):
    """ready() must not query: Django warns about database access during app
    initialization, and before the first migrate the table does not exist."""

    def setUp(self):
        SecuritySettings.objects.update_or_create(
            pk=1,
            defaults={'axes_cooloff_minutes': 15, 'axes_attempt_expiry_enabled': True},
        )
        django_settings.AXES_COOLOFF_TIME = None
        django_settings.AXES_USE_ATTEMPT_EXPIRATION = False
        cache.clear()

    def tearDown(self):
        request_started.disconnect(dispatch_uid=AXES_FIRST_REQUEST_UID)

    def test_ready_runs_no_query(self):
        with self.assertNumQueries(0):
            apps.get_app_config('nai_security').ready()
        self.assertIsNone(django_settings.AXES_COOLOFF_TIME)

    def test_first_request_loads_cooloff_and_expiry_once(self):
        apps.get_app_config('nai_security').ready()
        request_started.send(sender=None)
        self.assertEqual(django_settings.AXES_COOLOFF_TIME, timedelta(minutes=15))
        self.assertTrue(django_settings.AXES_USE_ATTEMPT_EXPIRATION)

        SecuritySettings.objects.filter(pk=1).update(axes_cooloff_minutes=20)
        cache.clear()
        request_started.send(sender=None)
        self.assertEqual(django_settings.AXES_COOLOFF_TIME, timedelta(minutes=15))
