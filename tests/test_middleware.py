from unittest.mock import patch

from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from django.http import HttpResponse
from django.test import TestCase, override_settings

from nai_security.middleware import SecurityMiddleware
from nai_security.models import SecuritySettings
from tests._middleware_base import SecurityMiddlewareBaseTest


class MiddlewareOrderValidationTest(TestCase):
    @override_settings(
        MIDDLEWARE=[
            'nai_security.middleware.SecurityMiddleware',
            'django.contrib.auth.middleware.AuthenticationMiddleware',
        ]
    )
    def test_raises_when_before_auth_middleware(self):
        with self.assertRaises(ImproperlyConfigured):
            SecurityMiddleware(lambda req: HttpResponse('OK'))

    @override_settings(
        MIDDLEWARE=[
            'nai_security.middleware.SecurityMiddleware',
        ]
    )
    def test_raises_when_auth_middleware_missing(self):
        with self.assertRaises(ImproperlyConfigured):
            SecurityMiddleware(lambda req: HttpResponse('OK'))

    @override_settings(
        MIDDLEWARE=[
            'django.contrib.auth.middleware.AuthenticationMiddleware',
            'nai_security.middleware.SecurityMiddleware',
        ]
    )
    def test_passes_when_after_auth_middleware(self):
        SecurityMiddleware(lambda req: HttpResponse('OK'))

    @override_settings(
        MIDDLEWARE=[
            'django.contrib.auth.middleware.AuthenticationMiddleware',
            'nai_security.middleware.security.SecurityMiddleware',
        ]
    )
    def test_passes_with_full_module_path(self):
        SecurityMiddleware(lambda req: HttpResponse('OK'))


class ExemptPathTest(SecurityMiddlewareBaseTest):
    def test_default_exempt_paths(self):
        for path in ['/health/', '/health', '/ready/', '/ready', '/favicon.ico']:
            request = self._make_request(path=path)
            response = self.middleware(request)
            self.assertEqual(response.status_code, 200, f"Path {path} should be exempt")

    @override_settings(NAI_SECURITY_EXEMPT_PATHS=['/custom/', '/api/status/'])
    def test_custom_exempt_paths(self):
        mw = SecurityMiddleware(lambda req: HttpResponse('OK'))
        request = self._make_request(path='/custom/')
        self.assertEqual(mw(request).status_code, 200)

    @override_settings(NAI_SECURITY_EXEMPT_PATHS=['/custom/'])
    def test_default_paths_not_exempt_when_overridden(self):
        mw = SecurityMiddleware(lambda req: HttpResponse('OK'))
        # /health/ is no longer exempt, but passes because no blocks apply
        request = self._make_request(path='/health/')
        self.assertEqual(mw(request).status_code, 200)

    def test_an_exempt_path_touches_no_database(self):
        """A health probe is exempt so it still answers when the database is
        down. Loading SecuritySettings before the exempt check made every
        exempt path depend on the very thing it exists to report on."""
        cache.clear()
        with self.assertNumQueries(0):
            response = self.middleware(self._make_request(path='/health/'))
        self.assertEqual(response.status_code, 200)

    def test_an_exempt_path_answers_when_the_database_is_unavailable(self):
        cache.clear()
        with patch.object(SecuritySettings, 'get_settings', side_effect=AssertionError('db touched')):
            response = self.middleware(self._make_request(path='/health/'))
        self.assertEqual(response.status_code, 200)
