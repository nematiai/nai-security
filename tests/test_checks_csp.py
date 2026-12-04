from unittest.mock import patch

import django
from django.test import SimpleTestCase, override_settings

from nai_security.checks import check_content_security_policy
from tests._checks_helpers import ids

CSP_MIDDLEWARE = 'django.middleware.csp.ContentSecurityPolicyMiddleware'
POLICY = {'default-src': ["'self'"]}


@patch.object(django, 'VERSION', (6, 0, 0, 'final', 0))
class ContentSecurityPolicyCheckTest(SimpleTestCase):
    @override_settings(MIDDLEWARE=['django.middleware.common.CommonMiddleware'], SECURE_CSP=POLICY)
    def test_flags_a_missing_middleware(self):
        result = check_content_security_policy(None)
        self.assertEqual(ids(result), ['nai_security.W010'])
        self.assertIn('not in MIDDLEWARE', result[0].msg)

    @override_settings(MIDDLEWARE=[CSP_MIDDLEWARE], SECURE_CSP={}, SECURE_CSP_REPORT_ONLY={})
    def test_flags_an_empty_policy(self):
        result = check_content_security_policy(None)
        self.assertEqual(ids(result), ['nai_security.W010'])
        self.assertIn('both empty', result[0].msg)

    @override_settings(MIDDLEWARE=[CSP_MIDDLEWARE], SECURE_CSP=POLICY)
    def test_silent_with_an_enforced_policy(self):
        self.assertEqual(check_content_security_policy(None), [])

    @override_settings(MIDDLEWARE=[CSP_MIDDLEWARE], SECURE_CSP={}, SECURE_CSP_REPORT_ONLY=POLICY)
    def test_silent_with_a_report_only_policy(self):
        self.assertEqual(check_content_security_policy(None), [])

    @override_settings(MIDDLEWARE=['csp.middleware.CSPMiddleware'])
    def test_silent_when_django_csp_sends_the_header(self):
        self.assertEqual(check_content_security_policy(None), [])

    @override_settings(MIDDLEWARE=[])
    def test_silent_before_django_6(self):
        with patch.object(django, 'VERSION', (5, 2, 18, 'final', 0)):
            self.assertEqual(check_content_security_policy(None), [])

    def test_runs_under_check_deploy(self):
        from django.core.checks import registry

        names = {c.__name__ for c in registry.registry.get_checks(include_deployment_checks=True)}
        self.assertIn('check_content_security_policy', names)
