from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase

from nai_security.models import AutomatedAction
from nai_security.response import evaluate_account
from tests._response import ALERT, make_user, reset, risky


class RevertTest(TestCase):
    def setUp(self):
        reset(auto_response_dry_run=False)
        mock.patch(ALERT).start()
        self.addCleanup(mock.patch.stopall)
        self.admin = get_user_model().objects.create_superuser('root', 'root@example.org', 'pw')
        self.client.force_login(self.admin)

    def test_the_admin_reverts_a_lock_and_records_who(self):
        user = risky(make_user())
        entry = evaluate_account(user)
        alert = AutomatedAction.objects.create(user=user, action='alert', score=40)
        response = self.client.post(
            '/admin/nai_security/automatedaction/',
            {'action': 'revert_selected', '_selected_action': [entry.pk, alert.pk]},
        )
        self.assertEqual(response.status_code, 302)
        user.refresh_from_db()
        entry.refresh_from_db()
        self.assertTrue(user.is_active)
        self.assertEqual(entry.reverted_by, self.admin)
        self.assertIsNotNone(entry.reverted_at)
        self.assertEqual(evaluate_account(user), None)

    def test_a_reverted_account_is_only_alerted_on_later(self):
        user = risky(make_user())
        evaluate_account(user).revert(self.admin)
        AutomatedAction.objects.update(created_at=AutomatedAction.objects.get().created_at.replace(year=2000))
        user.refresh_from_db()
        entry = evaluate_account(user)
        self.assertEqual(entry.action, 'alert')
        self.assertIn("not locked: a person reverted an earlier automated action", entry.reasons)

    def test_actions_cannot_be_deleted_or_added(self):
        self.assertEqual(self.client.get('/admin/nai_security/automatedaction/add/').status_code, 403)
        entry = AutomatedAction.objects.create(action='alert')
        self.assertEqual(self.client.get(f'/admin/nai_security/automatedaction/{entry.pk}/delete/').status_code, 403)
