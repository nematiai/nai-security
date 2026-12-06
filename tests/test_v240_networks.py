from datetime import timedelta

from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.test import TestCase, override_settings
from django.utils import timezone

from nai_security import networks
from nai_security.models import BlockedIP, BlockedNetwork, CrawlerRange, SecuritySettings, WhitelistedIP
from nai_security.networks import NetworkIndex, blocked_network, ip_group
from nai_security.services.auto_blocker import AutoBlocker
from tests._middleware_base import SecurityMiddlewareBaseTest
from tests._v240 import set_security


class NetworkIndexTest(TestCase):
    def test_matches_inside_and_not_outside(self):
        index = NetworkIndex([('203.0.113.0/24', 'hard', None), ('2001:db8::/32', 'auto', None)])
        self.assertEqual(index.match('203.0.113.77'), 'hard')
        self.assertEqual(index.match('2001:db8:5::1'), 'auto')
        self.assertIsNone(index.match('203.0.114.1'))
        self.assertIsNone(index.match('not-an-ip'))
        self.assertEqual(len(index), 2)

    def test_a_hard_block_wins_over_an_auto_block_around_it(self):
        index = NetworkIndex([('203.0.0.0/16', 'auto', None), ('203.0.113.0/24', 'hard', None)])
        self.assertEqual(index.match('203.0.113.5'), 'hard')
        self.assertEqual(index.match('203.0.5.5'), 'auto')

    def test_the_index_max_age_is_a_setting(self):
        loads = []
        self.addCleanup(networks._memo.pop, 'max-age', None)

        def load():
            loads.append(1)
            return []

        networks.cached_index('max-age', load)
        networks.cached_index('max-age', load)
        with override_settings(NAI_SECURITY_NETWORK_INDEX_MAX_AGE=0):
            networks.cached_index('max-age', load)
        self.assertEqual(len(loads), 2)

    def test_ip_group_is_the_v6_64_and_the_v4_address(self):
        self.assertEqual(ip_group('2001:db8:1:2:3:4:5:6'), '2001:db8:1:2::/64')
        self.assertEqual(ip_group('8.8.8.8'), '8.8.8.8')
        with self.settings(NAI_SECURITY_IPV6_PREFIX=128):
            self.assertEqual(ip_group('2001:db8::1'), '2001:db8::1')


class NetworkBlockTest(SecurityMiddlewareBaseTest):
    def test_an_address_inside_a_blocked_range_gets_403(self):
        BlockedNetwork.objects.create(cidr='203.0.113.0/24')
        self.assertEqual(self.middleware(self._make_request(ip='203.0.113.9')).status_code, 403)
        self.assertEqual(self.middleware(self._make_request(ip='203.0.114.9')).status_code, 200)

    def test_expired_or_inactive_ranges_do_not_block(self):
        BlockedNetwork.objects.create(cidr='203.0.113.0/24', expires_at=timezone.now() - timedelta(minutes=1))
        BlockedNetwork.objects.create(cidr='198.51.100.0/24', is_active=False)
        self.assertIsNone(blocked_network('203.0.113.9'))
        self.assertIsNone(blocked_network('198.51.100.9'))

    def test_a_feed_switched_off_stops_blocking_at_once(self):
        BlockedNetwork.objects.create(cidr='203.0.113.0/24', source='tor')
        row = SecuritySettings.get_settings()
        row.sync_tor_exits = True
        row.save()
        self.assertEqual(blocked_network('203.0.113.9'), 'hard')
        row.sync_tor_exits = False
        row.save()
        self.assertIsNone(blocked_network('203.0.113.9'))

    def test_a_bulk_delete_unblocks_at_once(self):
        BlockedNetwork.objects.create(cidr='203.0.113.0/24')
        self.assertEqual(blocked_network('203.0.113.9'), 'hard')
        BlockedNetwork.objects.all().delete()
        self.assertIsNone(blocked_network('203.0.113.9'))

    def test_a_block_cached_by_2_3_still_refuses(self):
        BlockedIP.objects.create(ip_address='5.5.5.5', reason='manual')
        cache.set('sec_blocked_ip:5.5.5.5', True, 300)
        self.assertEqual(self.middleware(self._make_request('/', ip='5.5.5.5')).status_code, 403)

    def test_clean_normalises_and_refuses_huge_ranges(self):
        row = BlockedNetwork(cidr='203.0.113.7/24')
        row.clean()
        self.assertEqual(row.cidr, '203.0.113.0/24')
        with self.assertRaises(ValidationError):
            BlockedNetwork(cidr='10.0.0.0/7').clean()


class Ipv6AutoBlockTest(TestCase):
    def setUp(self):
        set_security(auto_block_ip_duration_hours=24)

    def test_an_ipv6_offender_loses_its_whole_64(self):
        self.assertTrue(AutoBlocker.block_ip('2001:db8:1:1::5', 'probe'))
        row = BlockedNetwork.objects.get(cidr='2001:db8:1:1::/64')
        self.assertTrue(row.is_auto_blocked)
        self.assertEqual(blocked_network('2001:db8:1:1::ffff'), 'auto')
        self.assertFalse(AutoBlocker.block_ip('2001:db8:1:1::6', 'probe'))

    def test_a_whitelisted_neighbour_narrows_the_block_to_one_address(self):
        WhitelistedIP.objects.create(ip_address='2001:db8:1:1::1')
        AutoBlocker.block_ip('2001:db8:1:1::5', 'probe')
        self.assertFalse(BlockedNetwork.objects.exists())
        self.assertTrue(BlockedIP.objects.filter(ip_address='2001:db8:1:1::5').exists())

    def test_a_verified_crawler_is_never_auto_blocked(self):
        CrawlerRange.objects.create(crawler='googlebot', cidr='66.249.64.0/27')
        self.assertFalse(AutoBlocker.block_ip('66.249.64.5', 'probe'))

    def test_cleanup_releases_expired_networks(self):
        BlockedNetwork.objects.create(cidr='203.0.113.0/24', expires_at=timezone.now() - timedelta(hours=1))
        self.assertEqual(AutoBlocker.cleanup_expired_blocks(), 1)
        self.assertFalse(BlockedNetwork.objects.get().is_active)


class EscalationTest(TestCase):
    def _hours(self, ip='6.6.6.6'):
        row = BlockedIP.objects.get(ip_address=ip)
        return round((row.expires_at - timezone.now()).total_seconds() / 3600)

    def _reoffend(self, ip='6.6.6.6'):
        BlockedIP.objects.filter(ip_address=ip).update(expires_at=timezone.now() - timedelta(minutes=1))
        AutoBlocker.block_ip(ip, 'again')

    def test_off_by_default_every_block_lasts_the_same(self):
        set_security(auto_block_ip_duration_hours=2)
        AutoBlocker.block_ip('6.6.6.6', 'first')
        self._reoffend()
        self.assertEqual(self._hours(), 2)

    def test_each_repeat_multiplies_up_to_the_cap(self):
        set_security(auto_block_ip_duration_hours=2, auto_block_escalation_factor=3, auto_block_max_duration_hours=10)
        AutoBlocker.block_ip('6.6.6.6', 'first')
        self._reoffend()
        self.assertEqual(self._hours(), 6)
        self._reoffend()
        self.assertEqual(self._hours(), 10)
        self.assertEqual(BlockedIP.objects.get().offense_count, 3)

    def test_the_count_resets_after_a_long_clean_spell(self):
        set_security(auto_block_ip_duration_hours=2, auto_block_escalation_factor=3, auto_block_max_duration_hours=10)
        AutoBlocker.block_ip('6.6.6.6', 'first')
        BlockedIP.objects.update(expires_at=timezone.now() - timedelta(hours=11))
        AutoBlocker.block_ip('6.6.6.6', 'much later')
        self.assertEqual(self._hours(), 2)
