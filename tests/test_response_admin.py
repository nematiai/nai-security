import json

from django.contrib.admin.models import LogEntry
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.forms.models import model_to_dict
from django.test import TestCase
from django.utils import timezone

from nai_security.models import SecuritySettings
from tests._response import configure, reset

URL = '/admin/nai_security/securitysettings/'


def form_data(row):
    """What the browser posts for this row: unticked boxes and empty values are simply absent."""
    data = {}
    for name, value in model_to_dict(row).items():
        if value is None or value is False:
            continue
        data[name] = json.dumps(value) if isinstance(value, list | dict) else 'on' if value is True else value
    return data


class ScoreValidationTest(TestCase):
    def test_a_zero_score_is_rejected(self):
        with self.assertRaises(ValidationError) as caught:
            SecuritySettings(risk_alert_score=0, risk_lock_score=0).full_clean()
        self.assertEqual(set(caught.exception.message_dict), {'risk_alert_score', 'risk_lock_score'})


class CircuitBreakerAdminTest(TestCase):
    def setUp(self):
        reset()
        self.admin = get_user_model().objects.create_superuser('root', 'root@example.org', 'pw')
        self.client.force_login(self.admin)
        self.tripped_at = timezone.now()

    def trip(self):
        configure(auto_response_tripped=True, auto_response_tripped_at=self.tripped_at)

    def test_a_form_opened_before_the_trip_does_not_reset_it(self):
        stale = form_data(SecuritySettings.objects.get(pk=1))
        self.trip()
        response = self.client.post(f'{URL}1/change/', stale)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(SecuritySettings.objects.get(pk=1).auto_response_tripped)

    def test_the_reset_action_resets_it_and_records_who(self):
        self.trip()
        response = self.client.post(URL, {'action': 'reset_circuit_breaker', '_selected_action': [1]})
        self.assertEqual(response.status_code, 302)
        row = SecuritySettings.objects.get(pk=1)
        self.assertEqual((row.auto_response_tripped, row.auto_response_tripped_at), (False, self.tripped_at))
        entry = LogEntry.objects.get()
        self.assertEqual((entry.user, entry.change_message), (self.admin, "Reset the auto-response circuit breaker"))
