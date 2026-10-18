from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser
from django.core.cache import cache
from django.http import HttpResponse
from django.test import RequestFactory, TestCase

from nai_security.middleware import RateLimitLoggingMiddleware
from nai_security.models import (
    SecurityLog,
    SecuritySettings,
    WhitelistedUser,
)

User = get_user_model()


# ------------------------------------------------------------------
# RateLimitLoggingMiddleware
# ------------------------------------------------------------------


class RateLimitLoggingMiddlewareTest(TestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.middleware = RateLimitLoggingMiddleware(lambda req: HttpResponse('OK'))
        SecuritySettings.get_settings()
        cache.clear()

    def _make_request(self, limited=False, user=None):
        request = self.factory.get('/')
        request.META['REMOTE_ADDR'] = '8.8.8.8'
        request.META['HTTP_USER_AGENT'] = 'Mozilla/5.0'
        request.limited = limited
        request.country_code = ''
        request.user = user or AnonymousUser()
        return request

    def test_not_limited_passes_through(self):
        request = self._make_request(limited=False)
        response = self.middleware(request)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(SecurityLog.objects.filter(action='RATE_LIMIT').exists())

    def test_limited_request_logs_event(self):
        request = self._make_request(limited=True)
        self.middleware(request)
        self.assertTrue(SecurityLog.objects.filter(action='RATE_LIMIT').exists())

    def test_limited_request_with_unresolved_country(self):
        """SecurityMiddleware sets request.country_code to None whenever GeoIP
        cannot resolve the IP — the normal case on a private or unconfigured host."""
        request = self._make_request(limited=True)
        request.country_code = None
        self.middleware(request)
        self.assertEqual(SecurityLog.objects.get(action='RATE_LIMIT').country_code, '')

    def test_rate_limit_exemption_bypasses_logging(self):
        user = User.objects.create_user(username='ratelimituser', password='pass')
        WhitelistedUser.objects.create(user=user, exemption_type='rate_limit')
        request = self._make_request(limited=True, user=user)
        self.middleware(request)
        self.assertFalse(SecurityLog.objects.filter(action='RATE_LIMIT').exists())

    def test_all_exemption_bypasses_rate_limit_logging(self):
        user = User.objects.create_user(username='allexemptrl', password='pass')
        WhitelistedUser.objects.create(user=user, exemption_type='all')
        request = self._make_request(limited=True, user=user)
        self.middleware(request)
        self.assertFalse(SecurityLog.objects.filter(action='RATE_LIMIT').exists())

    def test_ip_block_exemption_does_not_bypass_rate_limit(self):
        user = User.objects.create_user(username='ipblockrl', password='pass')
        WhitelistedUser.objects.create(user=user, exemption_type='ip_block')
        request = self._make_request(limited=True, user=user)
        self.middleware(request)
        self.assertTrue(SecurityLog.objects.filter(action='RATE_LIMIT').exists())

    def test_anonymous_limited_request_logs(self):
        request = self._make_request(limited=True)
        self.middleware(request)
        self.assertTrue(SecurityLog.objects.filter(action='RATE_LIMIT').exists())
