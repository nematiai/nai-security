from django.test import override_settings

from nai_security.utils import get_client_ip
from tests._client_ip import ClientIPBaseTest


class GetClientIPTest(ClientIPBaseTest):
    def test_remote_addr(self):
        request = self._make_request(REMOTE_ADDR='1.2.3.4')
        self.assertEqual(get_client_ip(request), '1.2.3.4')

    def test_ignores_forwarded_headers_by_default(self):
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='5.6.7.8',
            HTTP_X_REAL_IP='3.3.3.3',
            REMOTE_ADDR='1.2.3.4',
        )
        self.assertEqual(get_client_ip(request), '1.2.3.4')

    def test_malformed_remote_addr_falls_back_to_localhost(self):
        request = self._make_request(REMOTE_ADDR='garbage')
        self.assertEqual(get_client_ip(request), '127.0.0.1')

    def test_ipv4_mapped_remote_addr_is_canonicalized(self):
        """gunicorn on [::] reports ::ffff:1.2.3.4; a BlockedIP row says 1.2.3.4."""
        request = self._make_request(REMOTE_ADDR='::ffff:1.2.3.4')
        self.assertEqual(get_client_ip(request), '1.2.3.4')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=True)
    def test_ipv4_mapped_forwarded_hop_is_canonicalized(self):
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='::ffff:203.0.113.9',
            REMOTE_ADDR='127.0.0.1',
        )
        self.assertEqual(get_client_ip(request), '203.0.113.9')

    def test_scoped_ipv6_is_rejected(self):
        """GenericIPAddressField cannot store a scope id — it raises DataError."""
        request = self._make_request(REMOTE_ADDR='fe80::1%eth0')
        self.assertEqual(get_client_ip(request), '127.0.0.1')

    def test_fallback_to_default(self):
        request = self._make_request()
        # RequestFactory sets REMOTE_ADDR to 127.0.0.1 by default
        self.assertEqual(get_client_ip(request), '127.0.0.1')
