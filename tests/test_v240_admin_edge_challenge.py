from datetime import timedelta
from unittest import mock

from django.core import signing
from django.test import TestCase, override_settings
from django.utils import timezone

from nai_security import challenge, edge
from nai_security.dashboard import dashboard_callback
from nai_security.models import BlockedIP, BlockedNetwork, SecurityLog
from tests._middleware_base import SecurityMiddlewareBaseTest, User
from tests._v240 import FakeResponse, set_security

SITEVERIFY = 'nai_security.signup.captcha.requests.post'


class DashboardTest(TestCase):
    def test_superuser_sees_the_dashboard(self):
        SecurityLog.log_event(ip_address='6.6.6.6', action='IP_BLOCK', path='/')
        self.client.force_login(User.objects.create_superuser('root', 'r@ex.com', 'x'))
        response = self.client.get('/admin/nai_security/securitylog/dashboard/')
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, '6.6.6.6')

    def test_staff_without_view_permission_is_refused(self):
        self.client.force_login(User.objects.create_user('s', password='x', is_staff=True))
        self.assertEqual(self.client.get('/admin/nai_security/securitylog/dashboard/').status_code, 403)

    def test_unfold_callback_adds_the_numbers(self):
        self.assertIn('last_24h', dashboard_callback(None, {})['nai_security'])


CF = {'NAI_SECURITY_CLOUDFLARE_API_TOKEN': 'tok', 'NAI_SECURITY_CLOUDFLARE_ZONE_ID': 'zone'}


@override_settings(**CF)
class EdgeTest(TestCase):
    def setUp(self):
        set_security(push_blocks_to_edge=True)

    def test_cloudflare_targets(self):
        self.assertEqual(edge.configuration('1.2.3.4'), {'target': 'ip', 'value': '1.2.3.4'})
        self.assertEqual(edge.configuration('2001:db8::/64'), {'target': 'ip_range', 'value': '2001:db8::/64'})
        self.assertIsNone(edge.configuration('1.2.0.0/20'))

    def test_pushes_new_blocks_and_lifts_expired_ones(self):
        BlockedIP.objects.create(ip_address='6.6.6.6', reason='probe')
        BlockedIP.objects.create(
            ip_address='7.7.7.7', edge_rule_id='old', expires_at=timezone.now() - timedelta(hours=1)
        )
        BlockedNetwork.objects.create(cidr='23.0.0.0/16', source='spamhaus')
        created = FakeResponse({'result': {'id': 'new'}})
        with (
            mock.patch('nai_security.edge.requests.post', return_value=created) as post,
            mock.patch('nai_security.edge.requests.delete', return_value=FakeResponse({})) as delete,
        ):
            self.assertEqual(edge.push_edge_blocks(), {'status': 'success', 'created': 1, 'removed': 1})
        self.assertEqual(post.call_args.kwargs['json']['configuration'], {'target': 'ip', 'value': '6.6.6.6'})
        self.assertTrue(post.call_args.args[0].endswith('/zones/zone/firewall/access_rules/rules'))
        self.assertEqual(post.call_args.kwargs['timeout'], 15)
        delete.assert_called_once()
        self.assertEqual(BlockedIP.objects.get(ip_address='6.6.6.6').edge_rule_id, 'new')
        self.assertEqual(BlockedIP.objects.get(ip_address='7.7.7.7').edge_rule_id, '')

    def test_a_bulk_delete_removes_the_edge_rules_after_commit(self):
        BlockedIP.objects.create(ip_address='6.6.6.6', edge_rule_id='r1')
        BlockedNetwork.objects.create(cidr='23.0.0.0/16', edge_rule_id='r2')
        with mock.patch('nai_security.edge.requests.delete', return_value=FakeResponse({})) as delete:
            with self.captureOnCommitCallbacks(execute=False) as pending:
                BlockedIP.objects.all().delete()
                BlockedNetwork.objects.all().delete()
            delete.assert_not_called()
            for callback in pending:
                callback()
        self.assertEqual(sorted(c.args[0].rsplit('/', 1)[1] for c in delete.call_args_list), ['r1', 'r2'])

    def test_a_broker_outage_still_removes_the_rule(self):
        BlockedIP.objects.create(ip_address='6.6.6.6', edge_rule_id='r1')
        with (
            mock.patch('nai_security.tasks.remove_edge_rule.delay', side_effect=OSError, create=True),
            mock.patch('nai_security.edge.requests.delete', return_value=FakeResponse({})) as delete,
            self.captureOnCommitCallbacks(execute=True),
        ):
            BlockedIP.objects.get().delete()
        delete.assert_called_once()

    @override_settings(NAI_SECURITY_EDGE_BATCH=1)
    def test_the_batch_size_is_a_setting(self):
        BlockedIP.objects.create(ip_address='6.6.6.6')
        BlockedIP.objects.create(ip_address='6.6.6.7')
        with mock.patch('nai_security.edge.requests.post', return_value=FakeResponse({'result': {'id': 'new'}})):
            self.assertEqual(edge.push_edge_blocks()['created'], 1)

    @override_settings(NAI_SECURITY_CLOUDFLARE_TIMEOUT=4)
    def test_the_cloudflare_timeout_is_a_setting(self):
        BlockedIP.objects.create(ip_address='6.6.6.6')
        with (
            mock.patch('nai_security.edge.requests.post', return_value=FakeResponse({'result': {'id': 'r'}})) as post,
            mock.patch('nai_security.edge.requests.delete', return_value=FakeResponse({})) as delete,
        ):
            edge.push_edge_blocks()
            edge.delete_rule('r')
        self.assertEqual((post.call_args.kwargs['timeout'], delete.call_args.kwargs['timeout']), (4, 4))

    def test_disabled_without_credentials(self):
        with override_settings(NAI_SECURITY_CLOUDFLARE_API_TOKEN=''):
            self.assertEqual(edge.push_edge_blocks(), {'status': 'disabled'})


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
