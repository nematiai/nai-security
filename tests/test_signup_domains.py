import importlib.util
import types
import unittest
from unittest import mock

from django.core.cache import cache
from django.test import TestCase

from nai_security.models import BlockedDomain
from nai_security.signup import is_undeliverable_domain
from tests._response import configure

HAVE_DNS = importlib.util.find_spec('dns') is not None
if HAVE_DNS:
    import dns.exception
    import dns.name
    import dns.resolver

RESOLVE = 'dns.resolver.resolve'


def mx(*records):
    return [types.SimpleNamespace(preference=p, exchange=dns.name.from_text(host)) for p, host in records]


class ReservedDomainTest(TestCase):
    def test_reserved_names_and_their_subdomains(self):
        for email in ('a@example.com', 'a@mail.example.org', 'a@EXAMPLE.NET.', 'a@x.test', 'a@foo.example',
                      'a@bar.invalid', 'a@localhost', 'a@box.localhost', 'no-domain'):  # fmt: skip
            with self.subTest(email=email):
                self.assertTrue(is_undeliverable_domain(email))
        for email in ('a@example.co', 'a@notexample.com', 'a@testing.io', 'a@test.com'):
            with self.subTest(email=email):
                self.assertFalse(is_undeliverable_domain(email))

    def test_signup_check_refuses_reserved_only_when_enabled(self):
        configure(domain_blocking_enabled=False)
        self.assertFalse(BlockedDomain.is_domain_blocked('a@example.com'))
        configure(domain_blocking_enabled=False, reject_reserved_domains=True)
        self.assertTrue(BlockedDomain.is_domain_blocked('a@example.com'))
        self.assertTrue(BlockedDomain.is_domain_blocked('a@qa.test'))
        self.assertFalse(BlockedDomain.is_domain_blocked('a@company.io'))


@unittest.skipUnless(HAVE_DNS, 'needs nai-security[dns]')
class MxCheckTest(TestCase):
    def setUp(self):
        cache.clear()
        configure(mx_check_enabled=True)

    def _undeliverable(self, side_effect, email='a@company.io'):
        with mock.patch(RESOLVE, side_effect=side_effect) as resolve:
            return is_undeliverable_domain(email), resolve

    def test_a_domain_with_mx_records_is_deliverable(self):
        verdict, resolve = self._undeliverable([mx((10, 'mx1.company.io.'), (20, 'mx2.company.io.'))])
        self.assertFalse(verdict)
        self.assertEqual(resolve.call_args.args[:2], ('company.io', 'MX'))

    def test_a_null_mx_is_undeliverable(self):
        self.assertTrue(self._undeliverable([mx((0, '.'))])[0])

    def test_nxdomain_is_undeliverable(self):
        self.assertTrue(self._undeliverable(dns.resolver.NXDOMAIN())[0])

    def test_no_mx_falls_back_to_address_records(self):
        self.assertFalse(self._undeliverable([dns.resolver.NoAnswer(), ['192.0.2.1']])[0])
        cache.clear()
        none = [dns.resolver.NoAnswer(), dns.resolver.NoAnswer(), dns.resolver.NoAnswer()]
        self.assertTrue(self._undeliverable(none)[0])

    def test_a_dns_timeout_lets_the_address_through_and_is_not_cached(self):
        self.assertFalse(self._undeliverable(dns.exception.Timeout())[0])
        verdict, resolve = self._undeliverable([mx((0, '.'))])
        self.assertTrue(verdict)
        resolve.assert_called_once()

    def test_the_verdict_is_cached(self):
        self._undeliverable([mx((0, '.'))])
        verdict, resolve = self._undeliverable(AssertionError('not cached'))
        self.assertTrue(verdict)
        resolve.assert_not_called()

    def test_off_means_no_dns_query(self):
        configure(mx_check_enabled=False)
        verdict, resolve = self._undeliverable(AssertionError('queried'))
        self.assertFalse(verdict)
        resolve.assert_not_called()

    def test_signup_check_refuses_a_domain_without_mail(self):
        with mock.patch(RESOLVE, side_effect=dns.resolver.NXDOMAIN()):
            self.assertTrue(BlockedDomain.is_domain_blocked('a@gone.io'))

    def test_without_dnspython_the_check_passes_and_warns(self):
        from nai_security.checks_signup import check_mx_dependency

        with mock.patch.dict('sys.modules', {'dns': None, 'dns.resolver': None, 'dns.exception': None}):
            self.assertFalse(is_undeliverable_domain('a@company.io'))
            self.assertEqual([w.id for w in check_mx_dependency(None)], ['nai_security.W020'])
        self.assertEqual(check_mx_dependency(None), [])
