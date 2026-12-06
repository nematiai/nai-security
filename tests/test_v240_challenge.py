from unittest import mock

from django.core import signing
from django.test import override_settings

from nai_security import challenge
from nai_security.models import BlockedIP, BlockedNetwork
from tests._middleware_base import SecurityMiddlewareBaseTest
from tests._v240 import FakeResponse, set_security

SITEVERIFY = 'nai_security.signup.captcha.requests.post'
TURNSTILE = {'NAI_SECURITY_TURNSTILE_SITE_KEY': 'site-key', 'NAI_SECURITY_TURNSTILE_SECRET_KEY': 'secret'}


@override_settings(**TURNSTILE)
class ChallengeTest(SecurityMiddlewareBaseTest):
    def setUp(self):
        super().setUp()
        set_security(challenge_auto_blocks=True)
        BlockedIP.objects.create(ip_address='6.6.6.6', is_auto_blocked=True)

    def test_an_auto_blocked_visitor_gets_the_challenge(self):
        response = self.middleware(self._make_request(ip='6.6.6.6'))
        self.assertEqual(response.status_code, 403)
        self.assertIn(b'data-sitekey="site-key"', response.content)

    def test_a_hard_network_block_wins_over_an_auto_ip_block(self):
        BlockedNetwork.objects.create(cidr='6.6.6.0/24')
        response = self.middleware(self._make_request(ip='6.6.6.6'))
        self.assertEqual(response.status_code, 403)
        self.assertNotIn(b'cf-turnstile', response.content)

    def test_the_pass_redirect_never_leaves_the_site(self):
        request = self.factory.post('/x', {'nai_challenge': '1', 'cf-turnstile-response': 'tok'})
        request.path = request.path_info = '//evil.example/x'
        request.META['REMOTE_ADDR'] = '6.6.6.6'
        request.user = self._make_request().user
        with mock.patch(SITEVERIFY, return_value=FakeResponse({'success': True})):
            response = self.middleware(request)
        self.assertEqual(response['Location'], '/%2Fevil.example/x')

    def test_a_manual_block_is_never_challenged(self):
        BlockedIP.objects.create(ip_address='5.5.5.5')
        self.assertNotIn(b'cf-turnstile', self.middleware(self._make_request(ip='5.5.5.5')).content)

    def test_a_solved_challenge_earns_a_pass_for_that_ip_only(self):
        request = self.factory.post('/page', {'nai_challenge': '1', 'cf-turnstile-response': 'tok'})
        request.META['REMOTE_ADDR'] = '6.6.6.6'
        request.user = self._make_request().user
        with mock.patch(SITEVERIFY, return_value=FakeResponse({'success': True})) as post:
            response = self.middleware(request)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(post.call_args.kwargs['data']['remoteip'], '6.6.6.6')
        cookie = response.cookies[challenge.COOKIE].value
        passed = self._make_request(ip='6.6.6.6')
        passed.COOKIES[challenge.COOKIE] = cookie
        self.assertEqual(self.middleware(passed).status_code, 200)
        BlockedIP.objects.create(ip_address='4.4.4.4', is_auto_blocked=True)
        elsewhere = self._make_request(ip='4.4.4.4')
        elsewhere.COOKIES[challenge.COOKIE] = cookie
        self.assertEqual(self.middleware(elsewhere).status_code, 403)

    def test_a_failed_verification_shows_the_challenge_again(self):
        request = self.factory.post('/page', {'nai_challenge': '1', 'cf-turnstile-response': 'bad'})
        request.META['REMOTE_ADDR'] = '6.6.6.6'
        request.user = self._make_request().user
        with mock.patch(SITEVERIFY, return_value=FakeResponse({'success': False})):
            self.assertEqual(self.middleware(request).status_code, 403)

    def test_an_odd_siteverify_answer_fails_closed(self):
        with mock.patch(SITEVERIFY, return_value=FakeResponse(['success'])):
            self.assertFalse(challenge.verify('tok', '6.6.6.6'))

    def test_a_forged_cookie_is_ignored(self):
        request = self._make_request(ip='6.6.6.6')
        request.COOKIES[challenge.COOKIE] = signing.dumps('6.6.6.6', salt='other')
        self.assertEqual(self.middleware(request).status_code, 403)
