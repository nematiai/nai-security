from nai_security.models import BlockedIP, SecurityLog
from tests._middleware_base import SecurityMiddlewareBaseTest
from tests._v240 import set_security

AGENT_UAS = (
    'artex-readonly/1.0',
    'ARTEX-worker/2.3',
    'artex-i21861-canary',
    'x artex-authorized-pentest',
    'Mozilla/5.0 ARTeX',
    'Mozilla/5.0 (ARTEX)',
    'ArtEx/1.0',
    'ArtExVerify/1.0',
    'artex-agent',
    'artex-judge-7',
    'artex-auth-pentest/1',
    'CyberStrikeAI/2.0',
    'scopeweaver/0.1',
    'spa-api-recon',
    'antifox-enrich/1',
    'hexstrike-http-framework/1',
    'HexStrike-BrowserAgent/1',
    'cyberstrikeai-webshell/1',
    'Fuzz Faster U Fool v2.1.0-dev',
    'Mozilla/5.0 (compatible exploit)',
    'ReconProbe/1.0',
    'Decepticon/1.0',
    'Mozilla/5.0 (compatible; Decepticon/1.0)',
    'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/<CHROME_VER> Safari/537.36',
    'Mozilla/5.0 (X11; Linux x86_64; rv:<FIREFOX_VER>) Gecko/20100101 Firefox/<FIREFOX_VER>',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/<CURRENT_VER> Safari/537.36',
)
MARKED_PATHS = (
    '/zzz-nonexistent-xyz123',
    '/x?f=ZZZ_NONEXISTENT_ABC.TXT',
    '/notexist-xyz',
    '/a/artex_write_probe',
    '/artx_persist_ok',
    '/artex_control_marker_zz9q',
    '/artex-probe-1',
    '/cb?code=aaaa&state=notvalidb64!!',
    '/cb?code=aaaa&state=notvalidb64%21%21',
    '/?q=hexstrikexsstest123',
    '/?c=osprobe%5Fid',
)
UNSIGNED = (
    {'path': '/api?token=eyJhbGciOiJub25lIn0.e30.'},
    {'HTTP_AUTHORIZATION': 'Bearer eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.e30.'},
    {'HTTP_AUTHORIZATION': 'Bearer eyJhbGciOiJOb25lIn0.e30.'},
    {'HTTP_COOKIE': 'session=eyJhbGciOiJOT05FIn0.e30.'},
)
NEAR_MISS_UAS = (
    'CartexMobile/3.2',
    'Cartex/1.0',
    'Mozilla/5.0 (compatible; smartex/1.0)',
    'smartex-agent/2.0',
    'smartex-readonly/1.0',
    'Scope Weaver/1.0',
    'MyDecepticon/2.0',
    'MyDecepticonApp/2.0',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36',
)
NEAR_MISS_REQUESTS = (
    {'path': '/artex/catalogue'},
    {'path': '/search?q=artex+painting+supplies'},
    {'path': '/oauth/callback?code=4%2F0AbCdEf&state=eyJub25jZSI6MX0'},
    {'HTTP_AUTHORIZATION': 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.c2ln'},
    {'HTTP_AUTHORIZATION': 'Bearer eyjhbgcioijub25lin0.e30.'},
    {'HTTP_X_REQUEST_NOTE': 'x-artex-replay-nonce'},
)


class AgentFingerprintTest(SecurityMiddlewareBaseTest):
    def _send(self, path='/', ip='45.33.1.7', **extra):
        return self.middleware(self._make_request(path, ip=ip, **extra))

    def _assert_blocked(self, rule, ip='45.33.1.7', **request):
        self.assertEqual(self._send(ip=ip, **request).status_code, 403, request)
        log = SecurityLog.objects.get(ip_address=ip, action='AGENTIC_ATTACK')
        self.assertEqual(log.details, rule)
        self.assertTrue(BlockedIP.objects.get(ip_address=ip).is_active)

    def test_framework_user_agents_are_refused_and_blocked(self):
        for n, ua in enumerate(AGENT_UAS):
            self._assert_blocked('AGENT_UA', ip=f'45.33.2.{n + 1}', user_agent=ua)

    def test_probe_markers_in_the_url_are_refused_and_blocked(self):
        for n, path in enumerate(MARKED_PATHS):
            self._assert_blocked('AGENT_MARKER', ip=f'45.33.3.{n + 1}', path=path)

    def test_framework_header_names_are_refused_and_blocked(self):
        self._assert_blocked('AGENT_HEADER', ip='45.33.4.1', HTTP_X_ARTX_KEY='k')
        self._assert_blocked('AGENT_HEADER', ip='45.33.4.2', HTTP_X_ARTEX_REPLAY_NONCE='n')

    def test_unsigned_tokens_are_refused_and_blocked(self):
        for n, request in enumerate(UNSIGNED):
            self._assert_blocked('JWT_ALG_NONE', ip=f'45.33.5.{n + 1}', **request)

    def test_near_misses_pass(self):
        for ua in NEAR_MISS_UAS:
            self.assertEqual(self._send(user_agent=ua).status_code, 200, ua)
        for request in NEAR_MISS_REQUESTS:
            self.assertEqual(self._send(**request).status_code, 200, request)
        self.assertFalse(SecurityLog.objects.filter(action__startswith='AGENTIC').exists())
        self.assertFalse(BlockedIP.objects.exists())

    def test_a_marker_another_page_triggered_is_refused_without_a_block(self):
        response = self._send('/notexist-xyz', HTTP_SEC_FETCH_SITE='cross-site')
        self.assertEqual(response.status_code, 403)
        self.assertEqual(SecurityLog.objects.get().action, 'AGENTIC_CROSS_SITE')
        self.assertFalse(BlockedIP.objects.exists())

    def test_a_cross_site_claim_does_not_spare_an_agent_user_agent(self):
        self._assert_blocked('AGENT_UA', user_agent='artex-pentest/1', HTTP_SEC_FETCH_SITE='cross-site')

    def test_auto_block_off_refuses_and_logs_only(self):
        set_security(agentic_auto_block=False)
        self.assertEqual(self._send(user_agent='artex-pentest/1').status_code, 403)
        self.assertTrue(SecurityLog.objects.filter(action='AGENTIC_ATTACK').exists())
        self.assertFalse(BlockedIP.objects.exists())

    def test_detection_off_lets_everything_through(self):
        set_security(agentic_detection_enabled=False)
        self.assertEqual(self._send('/notexist-xyz', user_agent='artex-pentest/1').status_code, 200)
        self.assertFalse(SecurityLog.objects.exists())
