from unittest import mock

from django.test import TestCase, override_settings

from nai_security.models import LoginHistory
from nai_security.response import evaluate_account, hooks
from nai_security.response.accounts import protection
from nai_security.response.expiry import expire_unverified_accounts
from nai_security.response.hooks import sweep_recent_accounts
from tests._response import ALERT, EXPIRY_ALERT, configure, make_user, reset, risky, without_user_fields

MODEL_BACKEND = 'django.contrib.auth.backends.ModelBackend'
PAGE = '/.well-known/security.txt'


class UnrecordedSessionTest(TestCase):
    def test_a_lock_ends_a_session_login_history_never_saw(self):
        reset(auto_response_dry_run=False, login_history_enabled=False)
        user = make_user()
        self.client.force_login(user, backend=MODEL_BACKEND)
        self.assertTrue(self.client.get(PAGE).wsgi_request.user.is_authenticated)
        with mock.patch(ALERT):
            self.assertEqual(evaluate_account(risky(user)).action, 'lock')
        self.assertFalse(LoginHistory.objects.exists())
        self.assertFalse(self.client.get(PAGE).wsgi_request.user.is_authenticated)


@override_settings(NAI_SECURITY_EMAIL_VERIFIED_CHECK='tests._response.never_verified')
class UserModelWithoutFieldsTest(TestCase):
    def setUp(self):
        reset(unverified_expiry_enabled=True)

    def test_no_staff_fields_is_no_crash(self):
        user = make_user('stale', joined_hours_ago=100)
        with without_user_fields('is_staff', 'is_superuser'), mock.patch(EXPIRY_ALERT):
            self.assertIsNone(protection(user))
            self.assertEqual(expire_unverified_accounts(), {'status': 'success', 'expired': 1, 'dry_run': True})

    def test_no_date_joined_is_a_status(self):
        with without_user_fields('date_joined'):
            self.assertEqual(expire_unverified_accounts(), {'status': 'no-date_joined'})
            self.assertEqual(sweep_recent_accounts(), {'status': 'no-date_joined'})

    def test_no_is_active_turns_a_lock_into_an_alert(self):
        configure(auto_response_dry_run=False)
        user = risky(make_user())
        with without_user_fields('is_active'), mock.patch(ALERT) as alert:
            entry = evaluate_account(user)
        self.assertEqual(entry.action, 'alert')
        self.assertIn("not locked: the user model has no is_active field", entry.reasons)
        alert.assert_called_once()
        user.refresh_from_db()
        self.assertTrue(user.is_active)


class SweepIsolationTest(TestCase):
    def test_one_failing_account_is_logged_and_skipped(self):
        reset()
        risky(make_user('a'))
        broken = make_user('b')
        real = hooks.evaluate_account

        def flaky(user, **kwargs):
            if user.pk == broken.pk:
                raise RuntimeError('host receiver down')
            return real(user, **kwargs)

        with (
            mock.patch.object(hooks, 'evaluate_account', flaky),
            mock.patch(ALERT),
            self.assertLogs('nai_security.response.hooks', 'ERROR') as logs,
        ):
            self.assertEqual(sweep_recent_accounts(), {'status': 'success', 'scanned': 2, 'acted': 1})
        self.assertIn(f"Risk sweep skipped user #{broken.pk}", logs.output[0])
