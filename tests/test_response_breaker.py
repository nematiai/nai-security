import threading
from unittest import mock

from django.contrib.auth import get_user_model
from django.db import connection
from django.test import TestCase, TransactionTestCase, override_settings, skipUnlessDBFeature

from nai_security.models import AutomatedAction, SecurityLog, SecuritySettings
from nai_security.response import actions, evaluate_account
from nai_security.response.expiry import expire_unverified_accounts
from tests._response import ALERT, EXPIRY_ALERT, make_user, reset, risky


def inactive():
    return get_user_model().objects.filter(is_active=False).count()


@override_settings(NAI_SECURITY_EMAIL_VERIFIED_CHECK='tests._response.never_verified')
class ExpiryBreakerTest(TestCase):
    def setUp(self):
        reset(unverified_expiry_enabled=True, auto_response_dry_run=False, auto_lock_limit=1)
        for patched in (ALERT, EXPIRY_ALERT):
            mock.patch(patched).start()
        self.addCleanup(mock.patch.stopall)

    def test_expiry_stops_at_the_limit_and_trips(self):
        for n in range(5):
            make_user(f'old{n}', joined_hours_ago=100)
        self.assertEqual(expire_unverified_accounts(), {'status': 'paused', 'expired': 1, 'dry_run': False})
        self.assertEqual(inactive(), 1)
        self.assertTrue(SecuritySettings.objects.get(pk=1).auto_response_tripped)
        self.assertEqual(SecurityLog.objects.filter(action='AUTO_RESPONSE_TRIPPED').count(), 1)
        self.assertEqual(expire_unverified_accounts(), {'status': 'paused', 'expired': 0, 'dry_run': False})
        self.assertEqual(inactive(), 1)

    def test_locks_and_expiries_share_one_limit(self):
        self.assertEqual(evaluate_account(risky(make_user('locked'))).action, 'lock')
        make_user('old', joined_hours_ago=100)
        self.assertEqual(expire_unverified_accounts()['status'], 'paused')
        self.assertEqual(inactive(), 1)


@skipUnlessDBFeature('has_select_for_update')
class ConcurrentLockTest(TransactionTestCase):
    def test_concurrent_workers_never_overshoot_the_limit(self):
        reset(auto_response_dry_run=False, auto_lock_limit=1)
        users = [risky(make_user('a')), make_user('b')]
        both_inside, errors, real = threading.Barrier(2, timeout=2), [], actions.deactivate

        def held_deactivate(user):
            try:
                both_inside.wait()
            except threading.BrokenBarrierError:
                pass
            real(user)

        def worker(user):
            try:
                evaluate_account(user)
            except Exception as exc:  # noqa: BLE001 — surfaced by the assertion below
                errors.append(exc)
            finally:
                connection.close()

        with mock.patch.object(actions, 'deactivate', held_deactivate), mock.patch(ALERT):
            threads = [threading.Thread(target=worker, args=(user,)) for user in users]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(AutomatedAction.objects.filter(action='lock', dry_run=False).count(), 1)
        self.assertEqual(inactive(), 1)
        self.assertTrue(SecuritySettings.objects.get(pk=1).auto_response_tripped)
