from django.core.exceptions import ImproperlyConfigured
from django.http import HttpResponse
from django.test import TestCase, override_settings

from nai_security.middleware import SecurityMiddleware
from tests._middleware_base import SecurityMiddlewareBaseTest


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
