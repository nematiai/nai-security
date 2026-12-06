import re
from datetime import timedelta
from unittest.mock import patch

from django.core.cache import cache
from django.db import connection
from django.test import TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from nai_security.models import SecurityLog, SecuritySettings
from nai_security.tasks import cleanup_security_logs


class CleanupSecurityLogsTest(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)

    def _aged_log(self, days):
        log = SecurityLog.log_event(ip_address='9.9.9.9', action='IP_BLOCK', path='/')
        SecurityLog.objects.filter(pk=log.pk).update(created_at=timezone.now() - timedelta(days=days))
        return log.pk

    def test_deletes_only_rows_past_the_retention_window(self):
        old, recent = self._aged_log(120), self._aged_log(10)
        self.assertEqual(cleanup_security_logs(), {'deleted': 1, 'retention_days': 90})
        self.assertFalse(SecurityLog.objects.filter(pk=old).exists())
        self.assertTrue(SecurityLog.objects.filter(pk=recent).exists())

    def test_zero_retention_keeps_everything(self):
        old = self._aged_log(400)
        row = SecuritySettings.get_settings()
        row.log_retention_days = 0
        row.save()
        self.assertEqual(cleanup_security_logs(), {'deleted': 0, 'retention_days': 0})
        self.assertTrue(SecurityLog.objects.filter(pk=old).exists())

    def test_keeps_deleting_past_the_first_batch(self):
        for _ in range(5):
            self._aged_log(200)
        self.assertEqual(cleanup_security_logs(batch_size=2)['deleted'], 5)
        self.assertEqual(SecurityLog.objects.count(), 0)

    @override_settings(NAI_SECURITY_LOG_CLEANUP_BATCH=2)
    def test_the_batch_size_is_a_setting(self):
        for _ in range(5):
            self._aged_log(200)
        with CaptureQueriesContext(connection) as queries:
            self.assertEqual(cleanup_security_logs()['deleted'], 5)
        self.assertEqual(sum(bool(re.search(r'LIMIT 2\b', q['sql'])) for q in queries), 3)

    def test_swallows_failure_and_reports_it(self):
        with patch('nai_security.models.SecurityLog.objects') as objects:
            objects.filter.side_effect = RuntimeError('boom')
            self.assertEqual(cleanup_security_logs(), {'error': 'boom'})
