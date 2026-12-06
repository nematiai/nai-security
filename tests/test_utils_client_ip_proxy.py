from django.test import override_settings

from nai_security.utils import get_client_ip
from tests._client_ip import ClientIPBaseTest


class GetClientIPTest(ClientIPBaseTest):
    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=True)
    def test_x_forwarded_for_single(self):
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='5.6.7.8',
            REMOTE_ADDR='127.0.0.1',
        )
        self.assertEqual(get_client_ip(request), '5.6.7.8')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=True)
    def test_x_forwarded_for_chain_reads_from_the_right(self):
        """One trusted proxy means the client is the LAST hop it appended."""
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='5.6.7.8, 10.0.0.1, 10.0.0.2',
            REMOTE_ADDR='127.0.0.1',
        )
        self.assertEqual(get_client_ip(request), '10.0.0.2')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=True)
    def test_x_forwarded_for_with_spaces(self):
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='  9.9.9.9 , 10.0.0.1',
            REMOTE_ADDR='127.0.0.1',
        )
        self.assertEqual(get_client_ip(request), '10.0.0.1')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=True)
    def test_client_cannot_spoof_by_prepending(self):
        """The client sent '1.2.3.4'; the proxy appended its real address."""
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='1.2.3.4, 203.0.113.9',
            REMOTE_ADDR='127.0.0.1',
        )
        self.assertEqual(get_client_ip(request), '203.0.113.9')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=2)
    def test_trusted_proxy_count_of_two(self):
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='1.2.3.4, 203.0.113.9, 10.0.0.1',
            REMOTE_ADDR='127.0.0.1',
        )
        self.assertEqual(get_client_ip(request), '203.0.113.9')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=2)
    def test_chain_shorter_than_proxy_count_falls_back(self):
        """A stripped or misconfigured header must not resolve to a client value."""
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='1.2.3.4',
            REMOTE_ADDR='198.51.100.7',
        )
        self.assertEqual(get_client_ip(request), '198.51.100.7')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=True)
    def test_malformed_forwarded_value_falls_back_to_remote_addr(self):
        request = self._make_request(
            HTTP_X_FORWARDED_FOR="10.0.0.1, ' OR 1=1--",
            REMOTE_ADDR='198.51.100.7',
        )
        self.assertEqual(get_client_ip(request), '198.51.100.7')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=True)
    def test_malformed_x_real_ip_falls_back_to_remote_addr(self):
        request = self._make_request(
            HTTP_X_REAL_IP='not-an-ip',
            REMOTE_ADDR='198.51.100.7',
        )
        self.assertEqual(get_client_ip(request), '198.51.100.7')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=True)
    def test_x_real_ip_is_never_trusted(self):
        """The client sets X-Real-IP verbatim; only REMOTE_ADDR is a fact."""
        request = self._make_request(
            HTTP_X_REAL_IP='3.3.3.3',
            REMOTE_ADDR='198.51.100.7',
        )
        self.assertEqual(get_client_ip(request), '198.51.100.7')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=2)
    def test_short_chain_does_not_fall_back_to_x_real_ip(self):
        """An off-by-one proxy count must not re-open header spoofing."""
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='1.2.3.4',
            HTTP_X_REAL_IP='9.9.9.9',
            REMOTE_ADDR='198.51.100.7',
        )
        self.assertEqual(get_client_ip(request), '198.51.100.7')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=-1)
    def test_negative_proxy_count_does_not_raise(self):
        """hops[-depth] with depth=-1 indexed from the left and blew up on a
        short chain — a 500 on every request."""
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='1.2.3.4',
            REMOTE_ADDR='198.51.100.7',
        )
        self.assertEqual(get_client_ip(request), '198.51.100.7')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=-1)
    def test_negative_proxy_count_ignores_forwarded_headers(self):
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='1.1.1.1, 2.2.2.2, 3.3.3.3',
            REMOTE_ADDR='198.51.100.7',
        )
        self.assertEqual(get_client_ip(request), '198.51.100.7')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS='2')
    def test_digit_string_is_honoured_as_a_proxy_count(self):
        """An uncast env var is a string; degrading it to depth 1 silently
        resolved the wrong hop."""
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='1.2.3.4, 203.0.113.9, 10.0.0.1',
            REMOTE_ADDR='127.0.0.1',
        )
        self.assertEqual(get_client_ip(request), '203.0.113.9')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS='yes')
    def test_non_numeric_setting_trusts_nothing(self):
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='1.2.3.4, 203.0.113.9',
            REMOTE_ADDR='198.51.100.7',
        )
        self.assertEqual(get_client_ip(request), '198.51.100.7')

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=True)
    def test_x_forwarded_for_takes_priority_over_x_real_ip(self):
        request = self._make_request(
            HTTP_X_FORWARDED_FOR='1.1.1.1',
            HTTP_X_REAL_IP='2.2.2.2',
            REMOTE_ADDR='127.0.0.1',
        )
        self.assertEqual(get_client_ip(request), '1.1.1.1')
