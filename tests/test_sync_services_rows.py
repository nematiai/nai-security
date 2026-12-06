from unittest.mock import patch

from django.core.cache import cache
from django.test import TestCase

from nai_security.models import BlockedDomain, SecuritySettings
from nai_security.services.sync_services import BadBotSync, DisposableDomainSync
from tests._sync import REQUESTS_GET, SyncBaseTest, _Response


class SyncCommentAndCountTest(SyncBaseTest):
    def test_indented_comment_is_not_stored_as_a_domain(self):
        body = '  # indented comment\nmailinator.com\n'
        with patch(REQUESTS_GET, return_value=_Response(body)):
            result = DisposableDomainSync.sync()

        self.assertEqual(result['added'], 1)
        self.assertEqual(
            set(BlockedDomain.objects.values_list('domain', flat=True)),
            {'mailinator.com'},
        )

    def test_added_counts_only_rows_actually_inserted(self):
        BlockedDomain.objects.create(domain='mailinator.com')
        with patch(REQUESTS_GET, return_value=_Response('mailinator.com\nguerrillamail.com\n')):
            result = DisposableDomainSync.sync()

        self.assertEqual(result['added'], 1)
        self.assertEqual(BlockedDomain.objects.count(), 2)


class SyncWithoutSettingsRowTest(TestCase):
    """No SecuritySettings row exists until an admin saves the page (R1-09)."""

    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()

    def test_domain_sync_records_time_with_no_settings_row(self):
        self.assertFalse(SecuritySettings.objects.exists())
        with patch(REQUESTS_GET, return_value=_Response('mailinator.com\n')):
            DisposableDomainSync.sync()
        self.assertIsNotNone(SecuritySettings.objects.get(pk=1).last_sync_at)

    def test_bad_bot_sync_records_time_with_no_settings_row(self):
        self.assertFalse(SecuritySettings.objects.exists())
        BadBotSync.sync()
        self.assertIsNotNone(SecuritySettings.objects.get(pk=1).last_sync_at)


def test_the_disposable_list_is_fetched_from_the_repos_default_branch():
    assert all('/disposable-email-domains/main/' in url for url in DisposableDomainSync.SOURCES)
