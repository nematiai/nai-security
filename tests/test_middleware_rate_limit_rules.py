from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser
from django.core.cache import cache
from django.http import HttpResponse
from django.test import RequestFactory, TestCase

from nai_security.middleware import RateLimitLoggingMiddleware
from nai_security.models import (
    RateLimitRule,
    SecurityLog,
    SecuritySettings,
    WhitelistedIP,
    WhitelistedUser,
)

User = get_user_model()


class RateLimitRuleEnforcementTest(TestCase):
    """RateLimitRule was admin-editable and read by nothing: operators configured
    limits that never applied."""

    def setUp(self):
        self.factory = RequestFactory()
        self.middleware = RateLimitLoggingMiddleware(lambda req: HttpResponse('OK'))
        SecuritySettings.get_settings()
        cache.clear()

    def _get(self, path='/api/v1/', user=None, ip='8.8.8.8', method='get'):
        request = getattr(self.factory, method)(path)
        request.META['REMOTE_ADDR'] = ip
        request.META['HTTP_USER_AGENT'] = 'Mozilla/5.0'
        request.user = user or AnonymousUser()
        return request

    def _rule(self, **kwargs):
        kwargs.setdefault('name', 'api')
        kwargs.setdefault('path_pattern', '/api/')
        kwargs.setdefault('rate', '1/m')
        return RateLimitRule.objects.create(**kwargs)

    def _status(self, **kwargs):
        return self.middleware(self._get(**kwargs)).status_code

    def test_an_empty_rule_table_costs_no_query(self):
        self.middleware(self._get())
        with self.assertNumQueries(0):
            self.assertEqual(self._status(), 200)

    def test_a_rule_denies_once_over_its_limit(self):
        self._rule()
        self.assertEqual(self._status(), 200)
        self.assertEqual(self._status(), 429)

    def test_a_denied_request_is_counted_once(self):
        """django-ratelimit never sees a request denied here, so the same request
        cannot be 429'd or logged by both."""
        self._rule()
        self.middleware(self._get())
        request = self._get()
        request.limited = True
        self.assertEqual(self.middleware(request).status_code, 429)
        self.assertEqual(SecurityLog.objects.filter(action='RATE_LIMIT').count(), 1)

    def test_an_unmatched_path_is_not_limited(self):
        self._rule()
        for _ in range(3):
            self.assertEqual(self._status(path='/other/'), 200)

    def test_a_method_scoped_rule_ignores_other_methods(self):
        self._rule(method='POST')
        for _ in range(3):
            self.assertEqual(self._status(), 200)
        self.assertEqual(self._status(method='post'), 200)
        self.assertEqual(self._status(method='post'), 429)

    def test_the_longest_matching_prefix_wins(self):
        self._rule(name='api', path_pattern='/api/', rate='100/m')
        self._rule(name='auth', path_pattern='/api/v1/auth/', rate='1/m')
        self.assertEqual(self._status(path='/api/v1/auth/login'), 200)
        self.assertEqual(self._status(path='/api/v1/auth/login'), 429)

    def test_a_whitelisted_ip_is_never_limited(self):
        self._rule()
        WhitelistedIP.objects.create(ip_address='8.8.8.8')
        for _ in range(3):
            self.assertEqual(self._status(), 200)

    def test_a_rate_limit_exempt_user_is_never_limited(self):
        self._rule()
        user = User.objects.create_user(username='rlexempt', password='pass')
        WhitelistedUser.objects.create(user=user, exemption_type='rate_limit')
        for _ in range(3):
            self.assertEqual(self._status(user=user), 200)

    def test_an_ip_block_exempt_user_is_still_limited(self):
        self._rule()
        user = User.objects.create_user(username='ipexempt', password='pass')
        WhitelistedUser.objects.create(user=user, exemption_type='ip_block')
        self.assertEqual(self._status(user=user), 200)
        self.assertEqual(self._status(user=user), 429)

    def test_loopback_is_never_limited(self):
        self._rule()
        for _ in range(3):
            self.assertEqual(self._status(ip='127.0.0.1'), 200)

    def test_an_exempt_path_is_never_limited(self):
        """A rule covering /health/ must not break the liveness probe the exempt
        path list exists to protect."""
        self._rule(path_pattern='/health/')
        for _ in range(3):
            self.assertEqual(self._status(path='/health/'), 200)

    def test_adding_a_rule_invalidates_the_cached_set(self):
        self.assertEqual(self._status(), 200)
        self._rule()
        self.assertEqual(self._status(), 200)
        self.assertEqual(self._status(), 429)

    def test_deleting_a_rule_invalidates_the_cached_set(self):
        rule = self._rule()
        self.assertEqual(self._status(), 200)
        self.assertEqual(self._status(), 429)
        rule.delete()
        self.assertEqual(self._status(), 200)

    def test_a_denial_counts_towards_the_rule_block_count(self):
        rule = self._rule()
        self.middleware(self._get())
        self.middleware(self._get())
        rule.refresh_from_db()
        self.assertEqual(rule.block_count + (cache.get(f"sec_rl_blocks:{rule.pk}") or 0), 1)

    def test_an_unparseable_rate_is_ignored_not_enforced(self):
        self._rule(rate='bogus')
        for _ in range(3):
            self.assertEqual(self._status(), 200)

    def test_the_path_prefix_is_normalized_before_matching(self):
        self._rule(path_pattern='/API/v1/')
        self.assertEqual(self._status(path='/api//v1//x'), 200)
        self.assertEqual(self._status(path='/api//v1//x'), 429)

    def test_a_sibling_route_is_not_covered_by_the_prefix(self):
        self._rule(path_pattern='/api')
        for _ in range(3):
            self.assertEqual(self._status(path='/api-internal/x'), 200)
