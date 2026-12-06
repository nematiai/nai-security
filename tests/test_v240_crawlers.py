from unittest import mock

from django.test import TestCase

from nai_security.models import BlockedUserAgent, CrawlerRange
from nai_security.services import crawler_feeds
from tests._middleware_base import SecurityMiddlewareBaseTest
from tests._v240 import FakeResponse, set_security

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
