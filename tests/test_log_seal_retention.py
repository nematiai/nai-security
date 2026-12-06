from datetime import timedelta
from unittest import mock

from django.test import TestCase, override_settings
from django.utils import timezone

from nai_security.log_seal import seal_pending
from nai_security.models import SecurityLog, SecurityLogSeal, SecuritySettings
from nai_security.tasks import cleanup_security_logs
from tests._log_seal import KEY, _problems, _rows


@override_settings(NAI_SECURITY_LOG_SIGNING_KEY=KEY)
class RetentionTest(TestCase):
    def setUp(self):
        SecuritySettings.objects.update_or_create(pk=1, defaults={'log_retention_days': 1})
        _rows(5, age=timedelta(days=3))
        with mock.patch('nai_security.log_seal.timezone.now', return_value=timezone.now() - timedelta(days=2)):
            seal_pending()

    def test_whole_aged_seals_go_and_the_seal_stays(self):
        self.assertEqual(cleanup_security_logs()['deleted'], 5)
        self.assertTrue(SecurityLogSeal.objects.exists())
        self.assertEqual(_problems(retention_days=1), [])

    def test_rows_removed_inside_the_auditors_window_are_reported(self):
        cleanup_security_logs()
        self.assertIn('found 0', _problems(retention_days=90)[0])
        self.assertIn('found 0', _problems()[0])

    def test_a_seal_newer_than_the_cutoff_keeps_its_rows(self):
        _rows(2, age=timedelta(days=2))
        seal_pending()
        self.assertEqual(cleanup_security_logs()['deleted'], 5)
        self.assertEqual(SecurityLog.objects.count(), 2)

    def test_unsealed_rows_past_the_newest_seal_still_expire(self):
        _rows(2, age=timedelta(days=3))
        self.assertEqual(cleanup_security_logs()['deleted'], 7)
