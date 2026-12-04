from django.test import RequestFactory, TestCase, override_settings

from nai_security.utils import get_client_ip


@override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=1)
class ApprovedProxyTest(TestCase):
    """A hop count is not a trust decision. The chain counts only from a peer we
    approved: any other peer wrote the whole chain itself, so counting from the
    right lands on a value the attacker chose."""

    def setUp(self):
        self.factory = RequestFactory()

    def _ip(self, remote, forwarded='1.2.3.4, 9.9.9.9'):
        request = self.factory.get('/')
        request.META.update(REMOTE_ADDR=remote, HTTP_X_FORWARDED_FOR=forwarded)
        return get_client_ip(request)

    def test_loopback_peer_is_approved_by_default(self):
        """nginx or gunicorn on the same host — the documented topology."""
        self.assertEqual(self._ip('127.0.0.1'), '9.9.9.9')

    def test_private_peer_is_approved_by_default(self):
        self.assertEqual(self._ip('10.1.2.3'), '9.9.9.9')

    def test_ipv4_mapped_loopback_peer_is_approved(self):
        self.assertEqual(self._ip('::ffff:127.0.0.1'), '9.9.9.9')

    def test_public_peer_is_not_approved_by_default(self):
        """An exposed origin, a misconfigured LB, or a count past the real hop
        count: the client supplied the chain, so REMOTE_ADDR is the only fact."""
        self.assertEqual(self._ip('198.51.100.7'), '198.51.100.7')

    @override_settings(NAI_SECURITY_APPROVED_PROXIES=['198.51.100.0/24'])
    def test_a_listed_cidr_is_approved(self):
        self.assertEqual(self._ip('198.51.100.7'), '9.9.9.9')

    @override_settings(NAI_SECURITY_APPROVED_PROXIES=['198.51.100.0/24'])
    def test_an_explicit_list_replaces_the_defaults(self):
        self.assertEqual(self._ip('127.0.0.1'), '127.0.0.1')

    @override_settings(NAI_SECURITY_APPROVED_PROXIES='198.51.100.7')
    def test_a_bare_string_is_read_as_one_entry(self):
        self.assertEqual(self._ip('198.51.100.7'), '9.9.9.9')

    @override_settings(NAI_SECURITY_APPROVED_PROXIES=['not-a-cidr'])
    def test_an_unparseable_list_approves_nothing(self):
        self.assertEqual(self._ip('127.0.0.1'), '127.0.0.1')
