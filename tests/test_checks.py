from django.test import TestCase, override_settings

from nai_security.checks import (
    check_admin_route,
    check_dangerous_routes,
    check_static_serving,
)
from tests._checks_helpers import ids, urlconf, view


class DangerousRouteCheckTest(TestCase):
    def test_ignores_a_regex_catch_all(self):
        """re_path source is regex, not a path: r'^.*$' read as '/.*$' made every
        SPA fallback a 'dangerous route' the operator was told to delete."""
        from django.urls import re_path

        with override_settings(ROOT_URLCONF=urlconf(re_path(r'^.*$', view))):
            result = check_dangerous_routes(None)
        self.assertEqual(ids(result), [])

    def test_flags_a_route_the_middleware_would_block(self):
        from django.urls import path

        with override_settings(ROOT_URLCONF=urlconf(path('.git/config', view))):
            result = check_dangerous_routes(None)
        self.assertEqual(ids(result), ['nai_security.W001'])
        self.assertIn('.git/config', result[0].msg)

    def test_flags_a_leak_path_route(self):
        from django.urls import path

        with override_settings(ROOT_URLCONF=urlconf(path('server-status', view))):
            self.assertEqual(ids(check_dangerous_routes(None)), ['nai_security.W001'])

    def test_silent_on_ordinary_routes(self):
        from django.urls import path

        with override_settings(ROOT_URLCONF=urlconf(path('accounts/login/', view))):
            self.assertEqual(check_dangerous_routes(None), [])

    def test_descends_into_included_urlconfs(self):
        from django.urls import include, path

        nested = urlconf(path('.env', view))
        with override_settings(ROOT_URLCONF=urlconf(path('api/', include(nested)))):
            result = check_dangerous_routes(None)
        self.assertEqual(ids(result), ['nai_security.W001'])
        self.assertIn('api/.env', result[0].msg)

    def test_well_known_is_not_flagged(self):
        from django.urls import path

        with override_settings(ROOT_URLCONF=urlconf(path('.well-known/acme-challenge/x', view))):
            self.assertEqual(check_dangerous_routes(None), [])

    def test_a_regex_catch_all_stays_silent_while_w002_and_w003_see_it(self):
        """The re_path skip belongs to W001 alone: scoping it to _routes() blinded the
        other two checks, which read the same generator."""
        from django.urls import re_path

        patterns = urlconf(
            re_path(r'^.*$', view),
            re_path(r'^admin/', view),
            re_path(r'^media/(?P<path>.*)$', view),
        )
        with override_settings(DEBUG=False, ROOT_URLCONF=patterns):
            self.assertEqual(check_dangerous_routes(None), [])
            self.assertEqual(ids(check_admin_route(None)), ['nai_security.W002'])
            self.assertEqual(ids(check_static_serving(None)), ['nai_security.W003'])


class AdminRouteCheckTest(TestCase):
    def test_flags_the_default_prefix(self):
        from django.urls import path

        with override_settings(ROOT_URLCONF=urlconf(path('admin/', view))):
            self.assertEqual(ids(check_admin_route(None)), ['nai_security.W002'])

    def test_flags_the_other_default_prefix(self):
        from django.urls import path

        with override_settings(ROOT_URLCONF=urlconf(path('django-admin/', view))):
            self.assertEqual(ids(check_admin_route(None)), ['nai_security.W002'])

    def test_flags_a_re_path_admin_mount(self):
        from django.urls import re_path

        with override_settings(ROOT_URLCONF=urlconf(re_path(r'^admin/', view))):
            self.assertEqual(ids(check_admin_route(None)), ['nai_security.W002'])

    def test_descends_through_a_re_path_include(self):
        from django.urls import include, path, re_path

        nested = urlconf(path('', view))
        with override_settings(ROOT_URLCONF=urlconf(re_path(r'^django-admin/', include(nested)))):
            self.assertEqual(ids(check_admin_route(None)), ['nai_security.W002'])

    def test_silent_on_a_custom_prefix(self):
        from django.urls import path

        with override_settings(ROOT_URLCONF=urlconf(path('back-office-9f2/', view))):
            self.assertEqual(check_admin_route(None), [])


class StaticServingCheckTest(TestCase):
    def test_flags_static_served_by_django_in_production(self):
        from django.urls import path

        with override_settings(DEBUG=False, ROOT_URLCONF=urlconf(path('static/<path:p>', view))):
            self.assertEqual(ids(check_static_serving(None)), ['nai_security.W003'])

    def test_flags_re_path_media_serving_the_canonical_footgun(self):
        """re_path(r'^media/(?P<path>.*)$', static.serve, ...) is the copy-pasted
        production media route W003 exists to catch."""
        from django.urls import re_path

        with override_settings(DEBUG=False, ROOT_URLCONF=urlconf(re_path(r'^media/(?P<path>.*)$', view))):
            self.assertEqual(ids(check_static_serving(None)), ['nai_security.W003'])

    def test_flags_re_path_static_serving(self):
        from django.urls import re_path

        with override_settings(DEBUG=False, ROOT_URLCONF=urlconf(re_path(r'^static/(?P<path>.*)$', view))):
            self.assertEqual(ids(check_static_serving(None)), ['nai_security.W003'])

    def test_silent_in_debug(self):
        from django.urls import path

        with override_settings(DEBUG=True, ROOT_URLCONF=urlconf(path('static/<path:p>', view))):
            self.assertEqual(check_static_serving(None), [])

    def test_silent_without_a_static_route(self):
        from django.urls import path

        with override_settings(DEBUG=False, ROOT_URLCONF=urlconf(path('api/v1/health/', view))):
            self.assertEqual(check_static_serving(None), [])


class UnloadableUrlconfTest(TestCase):
    def test_checks_stay_silent_rather_than_crash_manage_py_check(self):
        with override_settings(ROOT_URLCONF='tests.does_not_exist'):
            self.assertEqual(check_dangerous_routes(None), [])
            self.assertEqual(check_admin_route(None), [])
            self.assertEqual(check_static_serving(None), [])
