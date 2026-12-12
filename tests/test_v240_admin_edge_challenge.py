from datetime import timedelta
from unittest import mock

from django.test import TestCase, override_settings
from django.utils import timezone

from nai_security import edge
from nai_security.dashboard import dashboard_callback
from nai_security.models import BlockedIP, BlockedNetwork, SecurityLog
from tests._middleware_base import User
from tests._v240 import FakeResponse, set_security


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

    def test_a_visitor_the_app_would_challenge_is_challenged_at_the_edge(self):
        """'block' there meant nobody ever reached the app's Turnstile page."""
        BlockedIP.objects.create(ip_address='6.6.6.6', is_auto_blocked=True)
        BlockedIP.objects.create(ip_address='7.7.7.7')
        keys = {'NAI_SECURITY_TURNSTILE_SITE_KEY': 's', 'NAI_SECURITY_TURNSTILE_SECRET_KEY': 'k'}

        def modes():
            BlockedIP.objects.update(edge_rule_id='')
            answer = FakeResponse({'result': {'id': 'new'}})
            with mock.patch('nai_security.edge.requests.post', return_value=answer) as post:
                edge.push_edge_blocks()
            sent = [c.kwargs['json'] for c in post.call_args_list]
            return {body['configuration']['value']: body['mode'] for body in sent}

        self.assertEqual(modes(), {'6.6.6.6': 'block', '7.7.7.7': 'block'})
        set_security(challenge_auto_blocks=True)
        self.assertEqual(modes()['6.6.6.6'], 'block')
        with override_settings(**keys):
            self.assertEqual(modes(), {'6.6.6.6': 'managed_challenge', '7.7.7.7': 'block'})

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
