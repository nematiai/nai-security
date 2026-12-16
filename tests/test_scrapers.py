from unittest import mock

from django.core.exceptions import ValidationError
from django.test import TestCase, override_settings

from nai_security import challenge
from nai_security.middleware.scrapers import PASS_ON_HOSTING, TOOLS
from nai_security.models import BlockedUserAgent, CrawlerRange, RateLimitRule, SecurityLog, SecuritySettings
from nai_security.networks import bump_index
from nai_security.services.sync_services import BadBotSync
from tests._middleware_base import SecurityMiddlewareBaseTest, User
from tests._v240 import FakeResponse, set_security

SITEVERIFY = 'nai_security.signup.captcha.requests.post'
TURNSTILE = {'NAI_SECURITY_TURNSTILE_SITE_KEY': 'site-key', 'NAI_SECURITY_TURNSTILE_SECRET_KEY': 'secret'}
CHROME = (
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'
)
HOSTING = 'nai_security.middleware.scrapers.is_hosting_ip'


class ToolPatternTest(TestCase):
    def test_tools_match(self):
        for ua in (
            'python-requests/2.32.3',
            'Python/3.12 aiohttp/3.9.5',
            'python-httpx/0.27.0',
            'Python-urllib/3.12',
            'curl/8.7.1',
            'Wget/1.21.4',
            'Go-http-client/2.0',
            'okhttp/4.12.0',
            'Apache-HttpClient/4.5.14 (Java/17.0.2)',
            'Java/17.0.2',
            'node-fetch/1.0 (+https://github.com/bitinn/node-fetch)',
            'node',
            'axios/1.7.2',
            'got (https://github.com/sindresorhus/got)',
            'GuzzleHttp/7',
            'Ruby',
            'Scrapy/2.11.2 (+https://scrapy.org)',
            'PostmanRuntime/7.39.0',
            'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0 Safari/537.36',
            'Mozilla/4.5 (compatible; HTTrack 3.0x; Windows 98)',
            'Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1',
        ):
            with self.subTest(ua=ua):
                self.assertIsNotNone(TOOLS.search(ua))

    def test_browsers_and_search_engines_do_not(self):
        for ua in (
            CHROME,
            'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile Safari/604.1',
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0',
            'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
            'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)',
            'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36 Ruby',
        ):
            with self.subTest(ua=ua):
                self.assertIsNone(TOOLS.search(ua))

    def test_link_previews_pass_on_hosting(self):
        for ua in ('Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)', 'Mozilla/5.0 (compatible; Discordbot/2.0)',
                   'facebookexternalhit/1.1', 'Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)'):  # fmt: skip
            with self.subTest(ua=ua):
                self.assertIsNotNone(PASS_ON_HOSTING.search(ua))
        self.assertIsNone(PASS_ON_HOSTING.search(CHROME))


class ScraperToolTest(SecurityMiddlewareBaseTest):
    def setUp(self):
        super().setUp()
        set_security(block_scraper_tools=True, scraper_exempt_paths='/api/\n/_allauth/\n')

    def test_a_tool_is_refused_on_a_page(self):
        self.assertEqual(
            self.middleware(self._make_request('/pricing/', user_agent='python-requests/2.32')).status_code, 403
        )
        self.assertEqual(SecurityLog.objects.get().action, 'SCRAPER_BLOCK')

    def test_no_user_agent_is_refused_on_a_page(self):
        self.assertEqual(self.middleware(self._make_request('/', user_agent='')).status_code, 403)

    def test_exempt_paths_take_tools(self):
        for path in ('/api/', '/api/v1/items', '/_allauth/app/v1/auth/login'):
            with self.subTest(path=path):
                self.assertEqual(
                    self.middleware(self._make_request(path, user_agent='Dart/3.5 (dart:io)')).status_code, 200
                )

    def test_a_browser_passes(self):
        self.assertEqual(self.middleware(self._make_request('/pricing/', user_agent=CHROME)).status_code, 200)

    def test_off_by_default(self):
        set_security(block_scraper_tools=False)
        self.assertEqual(self.middleware(self._make_request('/', user_agent='curl/8.7.1')).status_code, 200)

    def test_a_tool_is_not_hostile(self):
        request = self._make_request('/', user_agent='curl/8.7.1')
        self.middleware(request)
        self.assertFalse(hasattr(request, 'nai_security_flag'))


class HostingPagesTest(SecurityMiddlewareBaseTest):
    def setUp(self):
        super().setUp()
        set_security(verify_crawlers=True, block_hosting_pages=True, scraper_exempt_paths='/api/\n')
        CrawlerRange.objects.create(crawler='bingbot', cidr='40.77.167.0/24')
        bump_index('crawlers')

    def _get(self, path='/', ip='3.3.3.3', user_agent=CHROME, hosting=True, **kwargs):
        with (
            mock.patch(HOSTING, return_value=hosting),
            mock.patch('nai_security.middleware.scrapers.get_asn', return_value=16509),
        ):
            return self.middleware(self._make_request(path, ip=ip, user_agent=user_agent, **kwargs))

    def test_cloud_traffic_is_refused_on_every_page(self):
        for path in ('/', '/blog/post/', '/pricing'):
            with self.subTest(path=path):
                self.assertEqual(self._get(path).status_code, 403)
        self.assertEqual(SecurityLog.objects.first().details, 'AS16509')

    def test_home_traffic_passes(self):
        self.assertEqual(self._get(hosting=False).status_code, 200)

    def test_exempt_paths_take_cloud_traffic(self):
        self.assertEqual(self._get('/api/v1/items').status_code, 200)

    def test_a_verified_crawler_passes(self):
        self.assertEqual(
            self._get(ip='40.77.167.10', user_agent='Mozilla/5.0 (compatible; bingbot/2.0)').status_code, 200
        )

    def test_link_previews_pass(self):
        self.assertEqual(
            self._get(user_agent='Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)').status_code, 200
        )

    def test_a_signed_in_user_passes(self):
        self.assertEqual(self._get(user=User.objects.create_user('u', password='x')).status_code, 200)

    @override_settings(**TURNSTILE)
    def test_with_turnstile_a_person_on_a_vpn_gets_the_challenge_and_then_through(self):
        response = self._get()
        self.assertEqual(response.status_code, 403)
        self.assertIn(b'data-sitekey="site-key"', response.content)
        request = self.factory.post('/', {'nai_challenge': '1', 'cf-turnstile-response': 'tok'})
        request.META.update(REMOTE_ADDR='3.3.3.3', HTTP_USER_AGENT=CHROME)
        request.user = self._make_request().user
        with (
            mock.patch(HOSTING, return_value=True),
            mock.patch(SITEVERIFY, return_value=FakeResponse({'success': True})),
        ):
            passed = self.middleware(request)
        self.assertEqual(passed.status_code, 303)
        again = self._make_request('/', ip='3.3.3.3', user_agent=CHROME)
        again.COOKIES[challenge.COOKIE] = passed.cookies[challenge.COOKIE].value
        with mock.patch(HOSTING, return_value=True):
            self.assertEqual(self.middleware(again).status_code, 200)

    def test_it_needs_verify_crawlers(self):
        row = SecuritySettings.get_settings()
        row.verify_crawlers = False
        with self.assertRaises(ValidationError):
            row.clean()

    def test_listed_paths_now_take_slash_for_the_whole_site(self):
        set_security(block_hosting_pages=False, hosting_blocked_paths='/\n')
        with mock.patch('nai_security.middleware.guards.is_hosting_ip', return_value=True):
            response = self.middleware(self._make_request('/deep/page/', ip='3.3.3.3'))
        self.assertEqual(response.status_code, 403)


class PageFloodTest(SecurityMiddlewareBaseTest):
    def setUp(self):
        super().setUp()
        set_security(page_views_per_minute=3, scraper_exempt_paths='/api/\n')
        self.enterContext(mock.patch('nai_security.middleware.scrapers.time.time', return_value=1_000_020.0))

    def _pages(self, n, path='/page/', ip='9.9.9.9'):
        return [self.middleware(self._make_request(path, ip=ip, user_agent=CHROME)).status_code for _ in range(n)]

    def test_over_the_limit_is_429_once_logged(self):
        codes = self._pages(5)
        self.assertEqual(codes, [200, 200, 200, 429, 429])
        self.assertEqual(SecurityLog.objects.filter(action='PAGE_FLOOD').count(), 1)

    def test_the_limit_is_per_address(self):
        self._pages(4)
        self.assertEqual(self._pages(1, ip='9.9.9.10'), [200])

    def test_exempt_paths_are_not_counted(self):
        self.assertEqual(self._pages(5, path='/api/items'), [200] * 5)

    def test_verified_crawlers_are_not_counted(self):
        CrawlerRange.objects.create(crawler='googlebot', cidr='66.249.64.0/27')
        bump_index('crawlers')
        self.assertEqual(self._pages(5, ip='66.249.64.5'), [200] * 5)

    @override_settings(**TURNSTILE)
    def test_with_turnstile_the_flood_gets_the_challenge(self):
        self._pages(3)
        response = self.middleware(self._make_request('/page/', ip='9.9.9.9', user_agent=CHROME))
        self.assertIn(b'cf-turnstile', response.content)


class SlashRuleTest(SecurityMiddlewareBaseTest):
    def test_a_slash_rate_limit_rule_covers_every_path(self):
        from nai_security.middleware import RateLimitLoggingMiddleware

        RateLimitRule.objects.create(name='site', path_pattern='/', rate='1/m')
        middleware = RateLimitLoggingMiddleware(lambda request: self.middleware(request))
        codes = [middleware(self._make_request('/deep/page/', ip='7.7.7.7')).status_code for _ in range(2)]
        self.assertEqual(codes, [200, 429])


class AiPolicyForBuiltInRowsTest(TestCase):
    def test_built_in_ai_rows_follow_the_switches(self):
        set_security(sync_bad_bots=True, block_ai_training=True, block_ai_assistants=False)
        BadBotSync.sync()
        rows = dict(
            BlockedUserAgent.objects.filter(pattern__in=['GPTBot', 'ChatGPT-User', 'AhrefsBot']).values_list(
                'pattern', 'is_active'
            )
        )
        self.assertEqual(rows, {'GPTBot': True, 'ChatGPT-User': False, 'AhrefsBot': True})

    def test_rows_seeded_as_scraper_take_their_ai_purpose(self):
        set_security(sync_bad_bots=True, block_ai_assistants=False)
        BlockedUserAgent.objects.create(pattern='ChatGPT-User', category='scraper', is_auto_synced=True, is_active=True)
        BadBotSync.sync()
        row = BlockedUserAgent.objects.get(pattern='ChatGPT-User')
        self.assertEqual((row.category, row.is_active), ('ai_assistant', False))

    def test_an_operator_row_is_left_alone(self):
        set_security(sync_bad_bots=True, block_ai_assistants=False)
        BlockedUserAgent.objects.create(
            pattern='ChatGPT-User', category='scraper', is_auto_synced=False, is_active=True
        )
        BadBotSync.sync()
        self.assertTrue(BlockedUserAgent.objects.get(pattern='ChatGPT-User').is_active)
