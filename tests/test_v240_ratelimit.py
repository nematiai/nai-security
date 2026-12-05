from unittest import mock

from django.contrib.auth.models import AnonymousUser
from django.core.cache import cache
from django.http import HttpResponse
from django.test import RequestFactory, TestCase

from nai_security.cache import distinct, hit
from nai_security.middleware import RateLimitLoggingMiddleware, SecurityMiddleware
from nai_security.models import RateLimitRule, SecuritySettings
from tests._middleware_base import User
from tests._v240 import cache_down


class _Base(TestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.limiter = RateLimitLoggingMiddleware(lambda r: HttpResponse('OK'))
        SecuritySettings.get_settings()

    def _req(self, ip='8.8.8.8', user=None, path='/api/x', **headers):
        request = self.factory.get(path, **headers)
        request.META['REMOTE_ADDR'] = ip
        request.user = user or AnonymousUser()
        return request

    def _rule(self, **kw):
        kw.setdefault('rate', '2/m')
        return RateLimitRule.objects.create(name='api', path_pattern='/api/', **kw)


class CacheOutageTest(_Base):
    """Redis gone used to raise out of the middleware: a 500 on every rate-limited path."""

    def test_rate_limited_path_answers_when_the_cache_is_down(self):
        self._rule(rate='1/m')
        with cache_down():
            statuses = [self.limiter(self._req()).status_code for _ in range(3)]
        self.assertEqual(statuses, [200, 200, 200])

    def test_security_middleware_answers_when_the_cache_is_down(self):
        middleware = SecurityMiddleware(lambda r: HttpResponse('OK'))
        with cache_down():
            self.assertEqual(middleware(self._req(path='/')).status_code, 200)


class CounterTest(TestCase):
    def test_hit_counts_inside_the_window(self):
        self.assertEqual([hit('k', 60) for _ in range(3)], [1, 2, 3])

    def test_hit_is_zero_when_the_cache_is_down(self):
        with cache_down():
            self.assertEqual(hit('k', 60), 0)

    def test_distinct_counts_each_member_once(self):
        self.assertEqual([distinct('s', m, 60) for m in ('a', 'a', 'b', 'a', 'c')], [1, 1, 2, 2, 3])


class RateLimitHeadersTest(_Base):
    def test_a_429_says_when_to_retry(self):
        self._rule()
        for _ in range(2):
            self.limiter(self._req())
        response = self.limiter(self._req())
        self.assertEqual(response.status_code, 429)
        self.assertTrue(1 <= int(response['Retry-After']) <= 60)
        self.assertEqual(response['X-RateLimit-Limit'], '2')
        self.assertEqual(response['X-RateLimit-Remaining'], '0')


class RateLimitKeyTest(_Base):
    def test_user_keyed_rule_counts_users_apart_on_one_ip(self):
        self._rule(rate='1/m', key_by='user')
        alice = User.objects.create_user('alice', password='x')
        bob = User.objects.create_user('bob', password='x')
        self.assertEqual(self.limiter(self._req(user=alice)).status_code, 200)
        self.assertEqual(self.limiter(self._req(user=bob)).status_code, 200)
        self.assertEqual(self.limiter(self._req(user=alice)).status_code, 429)

    def test_user_keyed_rule_falls_back_to_the_ip_for_anonymous(self):
        self._rule(rate='1/m', key_by='user')
        self.limiter(self._req())
        self.assertEqual(self.limiter(self._req()).status_code, 429)

    def test_header_keyed_rule_counts_keys_apart_and_never_stores_them(self):
        self._rule(rate='1/m', key_by='header', key_header='X-API-Key')
        self.assertEqual(self.limiter(self._req(HTTP_X_API_KEY='key-one')).status_code, 200)
        self.assertEqual(self.limiter(self._req(HTTP_X_API_KEY='key-two')).status_code, 200)
        self.assertEqual(self.limiter(self._req(HTTP_X_API_KEY='key-one')).status_code, 429)
        self.assertNotIn('key-one', repr(list(cache._cache)))

    def test_ipv6_addresses_in_one_64_share_a_budget(self):
        self._rule(rate='1/m')
        self.assertEqual(self.limiter(self._req(ip='2001:db8:1:1::1')).status_code, 200)
        self.assertEqual(self.limiter(self._req(ip='2001:db8:1:1::2')).status_code, 429)
        self.assertEqual(self.limiter(self._req(ip='2001:db8:1:2::1')).status_code, 200)


class SlidingWindowTest(_Base):
    def test_previous_window_still_counts_early_in_the_next(self):
        self._rule(rate='2/m', sliding_window=True)
        with mock.patch('time.time', return_value=6000.0 + 59):
            for _ in range(2):
                self.assertEqual(self.limiter(self._req()).status_code, 200)
        with mock.patch('time.time', return_value=6000.0 + 61):
            self.assertEqual(self.limiter(self._req()).status_code, 429)

    def test_fixed_window_resets_at_the_boundary(self):
        self._rule(rate='2/m')
        with mock.patch('time.time', return_value=6000.0 + 59):
            for _ in range(2):
                self.limiter(self._req())
        with mock.patch('time.time', return_value=6000.0 + 61):
            self.assertEqual(self.limiter(self._req()).status_code, 200)
