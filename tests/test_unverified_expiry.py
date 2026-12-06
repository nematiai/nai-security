from datetime import timedelta
from unittest import mock

from django.db import connection
from django.test import TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from nai_security.checks_signup import check_account_hooks
from nai_security.models import AutomatedAction, WhitelistedUser
from nai_security.response.expiry import expire_unverified_accounts
from tests._response import EXPIRY_ALERT, configure, make_user, reset

CHECK = 'tests.test_unverified_expiry.verified'


def verified(user):
    return user.first_name == 'verified'


@override_settings(NAI_SECURITY_EMAIL_VERIFIED_CHECK=CHECK)
class UnverifiedExpiryTest(TestCase):
    def setUp(self):
        reset(unverified_expiry_enabled=True)
        self.alert = mock.patch(EXPIRY_ALERT).start()
        self.addCleanup(mock.patch.stopall)
        self.stale = make_user('stale', joined_hours_ago=100)

    def test_off_by_default(self):
        configure(unverified_expiry_enabled=False)
        self.assertEqual(expire_unverified_accounts(), {'status': 'disabled'})

    def test_dry_run_records_but_deactivates_nobody(self):
        self.assertEqual(expire_unverified_accounts(), {'status': 'success', 'expired': 1, 'dry_run': True})
        self.stale.refresh_from_db()
        self.assertTrue(self.stale.is_active)
        self.assertTrue(AutomatedAction.objects.get(action='expire').dry_run)
        self.alert.assert_called_once()
        self.assertEqual(expire_unverified_accounts()['expired'], 0)

    def test_enforce_deactivates_only_old_unverified_unprotected_accounts(self):
        configure(auto_response_dry_run=False)
        keep = [
            make_user('fresh', joined_hours_ago=10),
            make_user('done', joined_hours_ago=100, first_name='verified'),
            make_user('staff', joined_hours_ago=100, is_staff=True),
            make_user('vip', joined_hours_ago=100),
        ]
        WhitelistedUser.objects.create(user=keep[3], exemption_type='all')
        self.assertEqual(expire_unverified_accounts()['expired'], 1)
        self.stale.refresh_from_db()
        self.assertFalse(self.stale.is_active)
        for user in keep:
            user.refresh_from_db()
            self.assertTrue(user.is_active, user.username)

    @override_settings(NAI_SECURITY_EXPIRY_BATCH=1)
    def test_one_run_is_bounded(self):
        make_user('stale2', joined_hours_ago=100)
        self.assertEqual(expire_unverified_accounts()['expired'], 1)

    def test_handled_accounts_add_no_queries(self):
        AutomatedAction.objects.create(action='expire', dry_run=True)
        expire_unverified_accounts()

        def queries_to_expire_one_more(name):
            make_user(name, joined_hours_ago=100)
            with CaptureQueriesContext(connection) as run:
                self.assertEqual(expire_unverified_accounts()['expired'], 1)
            return len(run)

        first = queries_to_expire_one_more('new1')
        for n in range(10):
            make_user(f'bulk{n}', joined_hours_ago=100)
        expire_unverified_accounts()
        self.assertEqual(queries_to_expire_one_more('new2'), first)

    def test_a_dry_run_account_is_recorded_once(self):
        expire_unverified_accounts()
        AutomatedAction.objects.update(created_at=timezone.now() - timedelta(hours=25))
        self.assertEqual(expire_unverified_accounts()['expired'], 0)
        self.assertEqual(AutomatedAction.objects.filter(user=self.stale).count(), 1)


class NoVerificationSourceTest(TestCase):
    def test_nothing_expires_and_the_check_says_why(self):
        reset(unverified_expiry_enabled=True)
        make_user('stale', joined_hours_ago=100)
        self.assertEqual(expire_unverified_accounts(), {'status': 'no-verification-source'})
        self.assertEqual([w.id for w in check_account_hooks(None)], ['nai_security.W022'])

    @override_settings(NAI_SECURITY_PROTECTED_ACCOUNT_CHECK='tests.nowhere.check')
    def test_an_unimportable_hook_is_reported(self):
        self.assertEqual([w.id for w in check_account_hooks(None)], ['nai_security.W021'])
