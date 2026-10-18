from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser
from django.core.cache import cache
from django.http import HttpResponse
from django.test import RequestFactory, TestCase

from nai_security.middleware import SecurityMiddleware
from nai_security.models import (
    SecuritySettings,
)

User = get_user_model()


class SecurityMiddlewareBaseTest(TestCase):
    """Base test class with shared setup for SecurityMiddleware tests."""

    def setUp(self):
        self.factory = RequestFactory()
        self.middleware = SecurityMiddleware(lambda req: HttpResponse('OK'))
        SecuritySettings.get_settings()
        cache.clear()

    def _make_request(self, path='/', ip='8.8.8.8', user_agent='Mozilla/5.0', user=None, **extra):
        request = self.factory.get(path, **extra)
        request.META['REMOTE_ADDR'] = ip
        request.META['HTTP_USER_AGENT'] = user_agent
        request.user = user or AnonymousUser()
        return request
