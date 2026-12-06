import unittest
from unittest import mock

from django.core.cache import cache
from django.test import TestCase

from nai_security.models import BlockedDomain, SecurityLog
from nai_security.signup import check_signup_velocity
from nai_security.signup.registrable import _psl, private_suffix, registrable_domain
from tests.test_signup_velocity import ALLOW, CAPTCHA, HAVE_PSL, IP, configure, signups

ALERT = 'nai_security.signup.velocity.send_alert'


def auto_block(email):
    """Trip the domain limit from enough IPs to auto-block; the new row and the alert text."""
    configure(signup_auto_block_domain=True, signup_auto_block_min_ips=1)
    signups(2, email)
    with mock.patch(ALERT) as alert:
        check_signup_velocity(email, IP)
    return BlockedDomain.objects.get(), alert.call_args.args[1]


@unittest.skipUnless(HAVE_PSL, 'needs nai-security[psl]')
class RegistrableDomainTest(TestCase):
    def setUp(self):
        cache.clear()
        configure(signup_global_limit=0, signup_domain_limit=2)

    def test_the_public_suffix_list_finds_the_owner(self):
        for name, key in (('x1.evil.io', 'evil.io'), ('mail.b.co.uk', 'b.co.uk'), ('alice.github.io', 'alice.github.io'),
                          ('io', 'io'), ('', '')):  # fmt: skip
            with self.subTest(name=name):
                self.assertEqual(registrable_domain(name), key)
        self.assertEqual(
            (private_suffix('x1.evil.io'), private_suffix('co.uk'), private_suffix('')), ('evil.io', None, None)
        )

    def test_random_subdomains_share_one_counter(self):
        signups(1, 'a@x1.evil.io')
        signups(1, 'b@x2.evil.io')
        self.assertEqual(check_signup_velocity('c@x3.evil.io', IP), CAPTCHA)
        self.assertTrue(SecurityLog.objects.get().details.endswith('domain=evil.io'))

    def test_the_auto_block_covers_every_subdomain(self):
        configure(signup_auto_block_domain=True, signup_auto_block_min_ips=1)
        signups(2, 'a@x1.evil.io')
        check_signup_velocity('c@x3.evil.io', IP)
        row = BlockedDomain.objects.get()
        self.assertEqual((row.domain, row.include_subdomains), ('evil.io', True))
        self.assertTrue(BlockedDomain.is_domain_blocked('z@x9.evil.io'))

    def test_a_public_suffix_is_blocked_exactly_never_with_its_subdomains(self):
        row, text = auto_block('a@co.uk')
        self.assertEqual((row.domain, row.include_subdomains), ('co.uk', False))
        self.assertTrue(BlockedDomain.is_domain_blocked('z@co.uk'))
        self.assertFalse(BlockedDomain.is_domain_blocked('z@a.co.uk'))
        self.assertNotIn('subdomains', text)

    def test_the_domain_or_its_registrable_domain_on_the_allowlist_exempts_it(self):
        configure(signup_domain_allowlist='uni.edu\nlab.other.edu')
        signups(3, 'a@cs.uni.edu')
        self.assertEqual(check_signup_velocity('b@ee.uni.edu', IP), ALLOW)
        signups(3, 'a@lab.other.edu')
        self.assertEqual(check_signup_velocity('b@lab.other.edu', IP), ALLOW)
        signups(2, 'a@x.other.edu')
        self.assertEqual(check_signup_velocity('b@x.other.edu', IP), CAPTCHA)


class WithoutPublicSuffixListTest(TestCase):
    def setUp(self):
        cache.clear()
        configure(signup_global_limit=0, signup_domain_limit=2)
        _psl.cache_clear()
        self.addCleanup(_psl.cache_clear)
        patcher = mock.patch.dict('sys.modules', {'publicsuffixlist': None})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_each_exact_domain_counts_alone(self):
        self.assertEqual(registrable_domain('x1.evil.io'), 'x1.evil.io')
        signups(2, 'a@x1.evil.io')
        self.assertEqual(check_signup_velocity('b@x2.evil.io', IP), ALLOW)
        self.assertEqual(check_signup_velocity('b@x1.evil.io', IP), CAPTCHA)

    def test_the_auto_block_is_the_exact_domain_only(self):
        self.assertIsNone(private_suffix('x1.evil.io'))
        row, text = auto_block('a@x1.evil.io')
        self.assertEqual((row.domain, row.include_subdomains), ('x1.evil.io', False))
        self.assertFalse(BlockedDomain.is_domain_blocked('z@sub.x1.evil.io'))
        self.assertNotIn('subdomains', text)


class IncludeSubdomainsTest(TestCase):
    def test_a_parent_row_with_include_subdomains_blocks_every_subdomain(self):
        BlockedDomain.objects.create(domain='evil.io', include_subdomains=True)
        for email in ('a@evil.io', 'a@sub.evil.io', 'a@x.y.EVIL.io.'):
            with self.subTest(email=email):
                self.assertTrue(BlockedDomain.is_domain_blocked(email))
        for email in ('a@notevil.io', 'a@evil.io.com', 'a@io'):
            with self.subTest(email=email):
                self.assertFalse(BlockedDomain.is_domain_blocked(email))

    def test_an_old_style_row_blocks_only_the_exact_domain(self):
        BlockedDomain.objects.create(domain='evil.io')
        self.assertTrue(BlockedDomain.is_domain_blocked('a@evil.io'))
        self.assertFalse(BlockedDomain.is_domain_blocked('a@sub.evil.io'))

    def test_a_bare_tld_row_is_never_a_parent(self):
        BlockedDomain.objects.create(domain='io', include_subdomains=True)
        self.assertFalse(BlockedDomain.is_domain_blocked('a@evil.io'))

    def test_the_domain_is_what_follows_the_last_at(self):
        BlockedDomain.objects.create(domain='x.io')
        self.assertTrue(BlockedDomain.is_domain_blocked('a@b@x.io'))
        self.assertFalse(BlockedDomain.is_domain_blocked('a@x.io@b'))
