import unittest
from unittest import mock

from django.core.cache import cache
from django.test import TestCase

from nai_security.models import BlockedDomain, BlockedIP, SecurityLog
from nai_security.services.auto_blocker import AutoBlocker
from nai_security.signup import check_signup_velocity
from tests.test_signup_velocity import HAVE_PSL, IP, configure, signups

ALERT = 'nai_security.signup.velocity.send_alert'
OTHER_IPS = ('198.51.100.1', '192.0.2.2')


class DomainAutoBlockTest(TestCase):
    def setUp(self):
        cache.clear()
        configure(signup_global_limit=0, signup_domain_limit=1, signup_auto_block_domain=True)

    @unittest.skipUnless(HAVE_PSL, 'subdomains are blocked only for a domain the Public Suffix List confirms')
    def test_blocks_the_domain_and_its_subdomains_as_spam_once_three_ips_share_it(self):
        signups(1)
        for ip in OTHER_IPS:
            signups(1, ip=ip)
        with mock.patch(ALERT) as alert:
            check_signup_velocity('b@spam-domain.io', IP)
        row = BlockedDomain.objects.get(domain='spam-domain.io')
        self.assertEqual((row.domain_type, row.include_subdomains, row.is_auto_synced, row.is_active),
                         ('spam', True, False, True))  # fmt: skip
        self.assertIn('signup limit', row.reason)
        alert.assert_called_once()
        self.assertIn('Auto-blocked spam-domain.io and its subdomains', alert.call_args.args[1])

    def test_one_busy_ip_never_blocks_its_domain(self):
        signups(6)
        with mock.patch(ALERT) as alert:
            check_signup_velocity('b@spam-domain.io', IP)
            self.assertFalse(BlockedDomain.objects.exists())
            for ip in OTHER_IPS:
                signups(1, ip=ip)
            check_signup_velocity('b@spam-domain.io', IP)
            check_signup_velocity('b@spam-domain.io', IP)
        self.assertTrue(BlockedDomain.objects.filter(domain='spam-domain.io').exists())
        self.assertEqual(alert.call_count, 2)

    def test_off_means_no_block_and_an_existing_row_is_never_reactivated(self):
        configure(signup_auto_block_domain=False, signup_auto_block_min_ips=1)
        signups(1)
        check_signup_velocity('b@spam-domain.io', IP)
        self.assertFalse(BlockedDomain.objects.exists())
        BlockedDomain.objects.create(domain='spam-domain.io', domain_type='custom', is_active=False)
        configure(signup_auto_block_domain=True)
        cache.clear()
        signups(1)
        check_signup_velocity('b@spam-domain.io', IP)
        row = BlockedDomain.objects.get(domain='spam-domain.io')
        self.assertEqual((row.domain_type, row.is_active, row.include_subdomains), ('custom', False, False))


class VelocityIsNoIpOffenceTest(TestCase):
    def setUp(self):
        cache.clear()

    def test_tripped_attempts_do_not_count_toward_the_ip_auto_blocker(self):
        configure(signup_global_limit=0, signup_domain_limit=1, auto_block_ip_threshold=3)
        signups(1)
        for _ in range(3):
            check_signup_velocity('b@spam-domain.io', IP)
        self.assertEqual(SecurityLog.objects.filter(action='SIGNUP_VELOCITY').count(), 3)
        self.assertFalse(AutoBlocker.check_and_block_ip(IP))

    def test_a_global_trip_never_ip_blocks_a_real_user_who_retries(self):
        configure(signup_global_limit=2, signup_domain_limit=0, auto_block_ip_threshold=5)
        signups(2, 'bot@spam-domain.io', ip='198.51.100.66')
        innocent = '192.0.2.44'
        with mock.patch(ALERT):
            for _ in range(10):
                check_signup_velocity('real.person@gmail.com', innocent)
        AutoBlocker.process_recent_events()
        self.assertEqual(SecurityLog.objects.filter(action='SIGNUP_VELOCITY', ip_address=innocent).count(), 10)
        self.assertFalse(BlockedIP.objects.filter(ip_address=innocent).exists())
