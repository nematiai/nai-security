from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from django.http import HttpResponse
from django.test import TestCase, override_settings

from nai_security.middleware import SecurityMiddleware
from nai_security.models import (
    SecuritySettings,
)

User = get_user_model()
from tests._middleware_base import SecurityMiddlewareBaseTest

# ------------------------------------------------------------------
# Middleware ordering validation
# ------------------------------------------------------------------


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


# ------------------------------------------------------------------
# Exempt paths
# ------------------------------------------------------------------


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


# ------------------------------------------------------------------
# Localhost bypass
# ------------------------------------------------------------------


@override_settings(NAI_SECURITY_EXEMPT_PATHS=['/health/', '/exports/*'])
class ExemptPrefixTest(SecurityMiddlewareBaseTest):
    def test_exact_entry_still_matches(self):
        request = self._make_request(path='/health/')
        self.assertEqual(self.middleware(request).status_code, 200)

    def test_star_entry_exempts_a_parameterized_route(self):
        """A dangerous suffix under an exempted prefix must not be blocked."""
        request = self._make_request(path='/exports/9f1c.sql')
        self.assertEqual(self.middleware(request).status_code, 200)

    def test_star_entry_does_not_exempt_everything(self):
        request = self._make_request(path='/other/9f1c.sql')
        self.assertEqual(self.middleware(request).status_code, 403)

    def test_traversal_cannot_escape_an_exempt_prefix(self):
        """'/exports/*' matched '/exports/../.env' verbatim, exempting the very
        path the middleware exists to block."""
        request = self._make_request(path='/exports/../.env')
        self.assertEqual(self.middleware(request).status_code, 403)

    def test_repeated_slashes_cannot_escape_an_exempt_prefix(self):
        request = self._make_request(path='/exports//..//.git/config')
        self.assertEqual(self.middleware(request).status_code, 403)


@override_settings(NAI_SECURITY_EXEMPT_PATHS=['/export*'])
class ExemptPrefixBoundaryTest(SecurityMiddlewareBaseTest):
    def test_prefix_matches_whole_segments_only(self):
        """A bare startswith let '/export*' exempt a sibling route it never named."""
        request = self._make_request(path='/exports-internal/.env')
        self.assertEqual(self.middleware(request).status_code, 403)

    def test_prefix_still_covers_its_own_subtree(self):
        request = self._make_request(path='/export/9f1c.sql')
        self.assertEqual(self.middleware(request).status_code, 200)

    def test_prefix_still_covers_itself(self):
        request = self._make_request(path='/export')
        self.assertEqual(self.middleware(request).status_code, 200)


class BareStarExemptPathTest(TestCase):
    @override_settings(NAI_SECURITY_EXEMPT_PATHS=['*'])
    def test_a_bare_star_is_refused_at_startup(self):
        """It silently exempted every request, i.e. disabled the middleware."""
        with self.assertRaises(ImproperlyConfigured) as ctx:
            SecurityMiddleware(lambda req: HttpResponse('OK'))
        self.assertIn('disables SecurityMiddleware', str(ctx.exception))

    @override_settings(NAI_SECURITY_EXEMPT_PATHS=['/health/', '/exports/*'])
    def test_ordinary_entries_still_build(self):
        self.assertIsNotNone(SecurityMiddleware(lambda req: HttpResponse('OK')))
