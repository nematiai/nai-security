from importlib import import_module
from unittest import mock

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings

from nai_security.models import AutomatedAction, LoginHistory, SecurityLog, SecuritySettings, WhitelistedUser
from nai_security.response import account_flagged, evaluate_account
from tests._response import ALERT, IP, configure, make_user, reset, risky


def protected(user):
    return user.username == 'paying'


def broken(user):
    raise RuntimeError('host check down')


class AutoResponseTest(TestCase):
    def setUp(self):
        reset()
        self.alert = mock.patch(ALERT).start()
        self.addCleanup(mock.patch.stopall)
        self.flagged = []
        account_flagged.connect(self._receive, dispatch_uid='test')
        self.addCleanup(account_flagged.disconnect, dispatch_uid='test')

    def _receive(self, sender, **kwargs):
        self.flagged.append(kwargs)

    def test_dry_run_is_the_default_and_changes_nothing(self):
        user = risky(make_user())
        entry = evaluate_account(user, ip=IP, source='signup')
        user.refresh_from_db()
        self.assertEqual((entry.action, entry.dry_run, user.is_active), ('lock', True, True))
        row = SecurityLog.objects.get(action='ACCOUNT_FLAGGED')
        self.assertIn('[dry-run] would lock', row.details)
        self.assertIn('domain spam.io', row.details)
        self.assertNotIn('mallory', row.details)
        self.assertTrue(self.alert.call_args.kwargs['always'])
        self.assertEqual(
            (self.flagged[0]['action'], self.flagged[0]['dry_run'], self.flagged[0]['score']), ('lock', True, 80)
        )

    def test_enforce_locks_and_ends_the_recorded_sessions(self):
        configure(auto_response_dry_run=False)
        user = risky(make_user())
        store = import_module(settings.SESSION_ENGINE).SessionStore()
        store.create()
        LoginHistory.objects.create(user=user, ip_address=IP, session_key=store.session_key)
        evaluate_account(user)
        user.refresh_from_db()
        self.assertFalse(user.is_active)
        self.assertFalse(store.exists(store.session_key))
        self.assertTrue(SecurityLog.objects.filter(action='ACCOUNT_AUTO_LOCKED').exists())
        self.assertEqual(get_user_model().objects.count(), 1)
        self.assertFalse(self.flagged[0]['dry_run'])

    def test_between_the_thresholds_only_alerts(self):
        configure(risk_lock_score=100)
        self.assertEqual(evaluate_account(risky(make_user())).action, 'alert')

    def test_the_same_account_is_not_reported_twice_a_day(self):
        user = risky(make_user())
        evaluate_account(user)
        evaluate_account(user)
        self.assertEqual(AutomatedAction.objects.count(), 1)

    def test_protected_accounts_are_only_alerted_on(self):
        configure(auto_response_dry_run=False)
        staff = risky(make_user('admin', is_staff=True))
        whitelisted = make_user('vip')
        WhitelistedUser.objects.create(user=whitelisted, exemption_type='rate_limit')
        for user in (staff, whitelisted):
            entry = evaluate_account(user)
            user.refresh_from_db()
            self.assertEqual((entry.action, user.is_active), ('alert', True))
        self.assertIn("not locked: staff account", AutomatedAction.objects.filter(user=staff).get().reasons)

    @override_settings(NAI_SECURITY_PROTECTED_ACCOUNT_CHECK='tests.test_auto_response.protected')
    def test_the_host_predicate_protects(self):
        configure(auto_response_dry_run=False)
        self.assertEqual(evaluate_account(risky(make_user('paying'))).action, 'alert')
        self.assertEqual(evaluate_account(make_user('free')).action, 'lock')

    @override_settings(NAI_SECURITY_PROTECTED_ACCOUNT_CHECK='tests.test_auto_response.broken')
    def test_a_failing_host_predicate_protects(self):
        configure(auto_response_dry_run=False)
        self.assertEqual(evaluate_account(risky(make_user())).action, 'alert')

    def test_the_circuit_breaker_stops_locking_until_a_person_resets_it(self):
        configure(auto_response_dry_run=False, auto_lock_limit=2)
        risky(make_user('a'))
        users = [make_user(name) for name in ('a2', 'b', 'c')]
        actions = [evaluate_account(user).action for user in users]
        self.assertEqual(actions, ['lock', 'lock', 'alert'])
        self.assertTrue(SecuritySettings.get_settings().auto_response_tripped)
        self.assertTrue(SecurityLog.objects.filter(action='AUTO_RESPONSE_TRIPPED').exists())
        self.assertEqual(evaluate_account(make_user('d')).action, 'alert')
        configure(auto_response_tripped=False)
        self.assertEqual(evaluate_account(make_user('e')).action, 'lock')

    def test_dry_run_locks_never_trip_the_breaker(self):
        configure(auto_lock_limit=1)
        risky(make_user('a'))
        for name in ('b', 'c', 'd'):
            self.assertEqual(evaluate_account(make_user(name)).action, 'lock')
        self.assertFalse(SecuritySettings.get_settings().auto_response_tripped)

    def test_a_failing_receiver_does_not_break_the_response(self):
        account_flagged.connect(broken_receiver, dispatch_uid='broken')
        self.addCleanup(account_flagged.disconnect, dispatch_uid='broken')
        self.assertIsNotNone(evaluate_account(risky(make_user())))


def broken_receiver(sender, **kwargs):
    raise RuntimeError('host receiver failed')
