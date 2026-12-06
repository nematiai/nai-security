import json
from unittest import mock

from django.test import TestCase, override_settings

from nai_security.models import BlockedNetwork, BlockedUserAgent, CrawlerRange, WhitelistedIP
from nai_security.services import crawler_feeds, feeds
from tests._middleware_base import SecurityMiddlewareBaseTest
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


AI_LIST = {
    '__usage_ai-training': {'function': 'AI Data Scrapers'},
    **{f'TrainBot{n}': {'function': 'AI Data Scrapers'} for n in range(50)},
    'SearchBotX': {'function': 'AI Search Crawlers'},
    'HelperAgent': {'function': 'AI Assistants'},
}


class AiCrawlerTest(TestCase):
    def setUp(self):
        set_security(sync_ai_crawlers=True)

    def test_off_by_default_so_an_upgrade_adds_no_blocks(self):
        set_security(sync_ai_crawlers=False)
        self.assertEqual(self._sync(), {'status': 'disabled'})
        self.assertFalse(BlockedUserAgent.objects.exists())

    def _sync(self, payload=AI_LIST):
        with mock.patch('nai_security.services.crawler_feeds.requests.get', return_value=FakeResponse(payload)):
            return crawler_feeds.sync_ai_crawlers()

    def test_classifies_by_purpose(self):
        self.assertEqual(crawler_feeds.classify('AI Search Crawlers'), 'ai_search')
        self.assertEqual(crawler_feeds.classify('AI Assistants'), 'ai_assistant')
        self.assertEqual(crawler_feeds.classify('LLM training.'), 'ai_training')

    def test_blocks_training_only_by_default_and_skips_policy_tokens(self):
        self.assertEqual(self._sync()['added'], 52)
        active = set(BlockedUserAgent.objects.filter(is_active=True).values_list('pattern', flat=True))
        self.assertIn('TrainBot1', active)
        self.assertNotIn('SearchBotX', active)
        self.assertFalse(BlockedUserAgent.objects.filter(pattern__startswith='__').exists())

    def test_policy_change_applies_without_a_sync(self):
        self._sync()
        set_security(block_ai_search=True)
        self.assertTrue(BlockedUserAgent.objects.get(pattern='SearchBotX').is_active)

    def test_operator_rows_are_never_touched(self):
        BlockedUserAgent.objects.create(pattern='HelperAgent', category='custom', is_active=True)
        self._sync()
        row = BlockedUserAgent.objects.get(pattern='HelperAgent')
        self.assertEqual((row.category, row.is_active), ('custom', True))

    def test_a_short_list_is_refused(self):
        self.assertEqual(self._sync({'OneBot': {'function': 'x'}})['status'], 'error')

    def test_bad_bot_rows_follow_the_ai_toggles(self):
        from nai_security.services.sync_services import BadBotSync

        BadBotSync.sync()
        bots = {'ChatGPT-User': {'function': 'AI Assistants'}, 'GPTBot': {'function': 'AI Data Scrapers'}}
        self._sync({**AI_LIST, **bots})
        BadBotSync.sync()
        rows = BlockedUserAgent.objects.filter(pattern__in=['ChatGPT-User', 'GPTBot', 'nikto'])
        self.assertEqual({r.pattern: (r.category, r.is_active) for r in rows},
                         {'ChatGPT-User': ('ai_assistant', False), 'GPTBot': ('ai_training', True), 'nikto': ('attack', True)})  # fmt: skip


class CrawlerVerificationTest(SecurityMiddlewareBaseTest):
    GOOGLEBOT = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'

    def setUp(self):
        super().setUp()
        set_security(verify_crawlers=True)
        payload = {'prefixes': [{'ipv4Prefix': '66.249.64.0/27'}, {'ipv6Prefix': '2001:4860:4801:10::/64'}]}
        with mock.patch('nai_security.services.crawler_feeds.requests.get', return_value=FakeResponse(payload)):
            crawler_feeds.sync_crawler_ranges()

    def test_a_fake_googlebot_is_blocked(self):
        response = self.middleware(self._make_request(ip='8.8.8.8', user_agent=self.GOOGLEBOT))
        self.assertEqual(response.status_code, 403)

    def test_a_real_googlebot_passes(self):
        response = self.middleware(self._make_request(ip='66.249.64.5', user_agent=self.GOOGLEBOT))
        self.assertEqual(response.status_code, 200)

    def test_a_crawler_without_a_synced_list_is_not_judged(self):
        CrawlerRange.objects.filter(crawler='bingbot').delete()
        crawler_feeds.bump_index('crawlers')
        response = self.middleware(self._make_request(user_agent='Mozilla/5.0 (compatible; bingbot/2.0)'))
        self.assertEqual(response.status_code, 200)

    def test_a_private_range_in_a_crawler_list_is_refused(self):
        with self.assertRaises(ValueError):
            crawler_feeds._prefixes({'prefixes': [{'ipv4Prefix': '10.0.0.0/8'}]})
