import json
from unittest import mock

from django.test import TestCase, override_settings

from nai_security.models import BlockedNetwork, WhitelistedIP
from nai_security.services import crawler_feeds, feeds
from tests._v240 import FakeResponse, set_security

PUBLIC = [f"{a}.{b}.0.0/16" for a in (23, 45, 91) for b in range(200)]


def _drop(cidrs):
    lines = [json.dumps({'cidr': c, 'sblid': 'SBL1'}) for c in cidrs]
    return '\n'.join([*lines, json.dumps({'type': 'metadata', 'records': len(cidrs)})])


class GuardTest(TestCase):
    def test_parses_drop_and_skips_the_metadata_line(self):
        self.assertEqual(feeds.parse_spamhaus([_drop(['23.0.0.0/16'])]), ['23.0.0.0/16'])

    def test_a_private_range_refuses_the_whole_feed(self):
        with self.assertRaises(feeds.FeedRejected):
            feeds.validate('spamhaus', [*PUBLIC, '10.0.0.0/8'])

    def test_a_short_feed_is_refused(self):
        with self.assertRaises(feeds.FeedRejected):
            feeds.validate('spamhaus', PUBLIC[:10])

    def test_a_range_holding_a_whitelisted_ip_is_dropped(self):
        WhitelistedIP.objects.create(ip_address='23.5.1.1')
        self.assertNotIn('23.5.0.0/16', feeds.validate('spamhaus', PUBLIC))


class SyncTest(TestCase):
    def _sync(self, cidrs):
        with mock.patch('nai_security.services.feeds._get', return_value=_drop(cidrs)):
            return feeds.sync_network_feeds()['spamhaus']

    def test_sync_adds_then_replaces(self):
        set_security(sync_spamhaus_drop=True)
        self.assertEqual(self._sync(PUBLIC)['added'], 600)
        feeds.cache.delete('sec_feed_fetch:spamhaus')
        result = self._sync(PUBLIC[1:])
        self.assertEqual((result['added'], result['removed']), (0, 1))

    def test_a_refused_feed_keeps_the_previous_list(self):
        set_security(sync_spamhaus_drop=True)
        self._sync(PUBLIC)
        feeds.cache.delete('sec_feed_fetch:spamhaus')
        self.assertEqual(self._sync([*PUBLIC, '192.168.0.0/16'])['status'], 'error')
        self.assertEqual(BlockedNetwork.objects.filter(source='spamhaus').count(), 600)

    def test_fetches_at_most_once_an_hour(self):
        set_security(sync_spamhaus_drop=True)
        self._sync(PUBLIC)
        self.assertEqual(self._sync(PUBLIC)['status'], 'too_soon')

    def test_switching_the_feed_off_removes_its_rows(self):
        BlockedNetwork.objects.create(cidr='23.0.0.0/16', source='spamhaus')
        self.assertEqual(self._sync(PUBLIC), {'status': 'disabled', 'removed': 1})

    @override_settings(NAI_SECURITY_FEED_REFETCH_SECONDS=0)
    def test_the_refetch_interval_is_a_setting(self):
        set_security(sync_spamhaus_drop=True)
        self._sync(PUBLIC)
        self.assertEqual(self._sync(PUBLIC)['status'], 'success')

    @override_settings(NAI_SECURITY_FEED_TIMEOUT=7)
    def test_every_list_download_uses_the_feed_timeout(self):
        from nai_security.services.sync_services import DisposableDomainSync

        set_security(sync_spamhaus_drop=True, sync_ai_crawlers=True, verify_crawlers=True, sync_disposable_domains=True)
        with mock.patch('requests.get', return_value=FakeResponse(status=503)) as get:
            feeds.sync_network_feeds(), crawler_feeds.sync_ai_crawlers(), crawler_feeds.sync_crawler_ranges()
            DisposableDomainSync.sync()
        self.assertEqual({c.kwargs['timeout'] for c in get.call_args_list}, {7})

    def test_tor_list_is_one_ip_per_line(self):
        self.assertEqual(feeds.parse_tor('# head\n1.2.3.4\n\n5.6.7.8\n'), ['1.2.3.4', '5.6.7.8'])
