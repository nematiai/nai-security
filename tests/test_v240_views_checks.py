import json
from datetime import UTC, datetime, timedelta

import django
from django.test import RequestFactory, TestCase, override_settings

from nai_security import checks_csp, checks_hardening
from nai_security.models import SecurityLog
from nai_security.views import csp_report, security_txt
from tests._middleware_base import User


def _post(body, content_type='application/csp-report', ip='8.8.8.8'):
    request = RequestFactory().post('/security/csp-report/', body, content_type=content_type)
    request.META['REMOTE_ADDR'] = ip
    return request


class CspReportTest(TestCase):
    def test_logs_a_report_uri_violation(self):
        body = json.dumps({'csp-report': {'document-uri': 'https://ex.com/page', 'violated-directive': 'script-src',
                                          'blocked-uri': 'https://evil.test/x.js'}})  # fmt: skip
        self.assertEqual(csp_report(_post(body)).status_code, 204)
        row = SecurityLog.objects.get(action='CSP_VIOLATION')
        self.assertEqual(row.path, '/page')
        self.assertIn('evil.test', row.details)

    def test_logs_reporting_api_batches(self):
        body = json.dumps([{'type': 'csp-violation', 'body': {'effectiveDirective': 'img-src', 'blockedURL': 'data'}},
                           {'type': 'deprecation', 'body': {}}])  # fmt: skip
        csp_report(_post(body, 'application/reports+json'))
        self.assertEqual(SecurityLog.objects.filter(action='CSP_VIOLATION').count(), 1)

    def test_rejects_junk_and_oversize(self):
        self.assertEqual(csp_report(_post('not json')).status_code, 400)
        self.assertEqual(csp_report(_post('x' * 70000)).status_code, 413)

    @override_settings(NAI_SECURITY_CSP_REPORT_MAX_BYTES=10)
    def test_the_size_limit_is_a_setting(self):
        self.assertEqual(csp_report(_post('[' + ' ' * 20 + ']')).status_code, 413)

    @override_settings(NAI_SECURITY_CSP_REPORTS_PER_POST=1)
    def test_the_reports_per_post_limit_is_a_setting(self):
        body = json.dumps([{'type': 'csp-violation', 'body': {'effectiveDirective': 'img-src'}}] * 3)
        csp_report(_post(body, 'application/reports+json'))
        self.assertEqual(SecurityLog.objects.filter(action='CSP_VIOLATION').count(), 1)

    def test_reports_never_count_toward_an_auto_block(self):
        from nai_security.services.auto_blocker import AutoBlocker

        body = json.dumps([{'type': 'csp-violation', 'body': {}}] * 20)
        csp_report(_post(body, 'text/plain', ip='9.9.9.9'))
        self.assertEqual(SecurityLog.objects.filter(ip_address='9.9.9.9').count(), 20)
        self.assertFalse(AutoBlocker.check_and_block_ip('9.9.9.9'))

    def test_no_event_a_third_party_can_write_counts_toward_an_auto_block(self):
        from nai_security.services.auto_blocker import AutoBlocker
        from tests._v240 import set_security

        set_security(auto_block_ip_threshold=3)
        actions = ('CSP_VIOLATION', 'CHALLENGE_PASSED', 'PWNED_PASSWORD', 'HONEYPOT_CROSS_SITE', 'PATH_BLOCK')
        for number, action in enumerate(actions, 1):
            for _ in range(3):
                SecurityLog.log_event(ip_address=f'9.9.9.{number}', action=action, path='/')
            with self.subTest(action=action):
                self.assertEqual(AutoBlocker.check_and_block_ip(f'9.9.9.{number}'), action == 'PATH_BLOCK')

    def test_a_malformed_content_length_is_refused_not_a_crash(self):
        request = _post('{}')
        request.META['CONTENT_LENGTH'] = 'abc'
        self.assertEqual(csp_report(request).status_code, 400)

    @override_settings(NAI_SECURITY_CSP_REPORTS_PER_HOUR=2)
    def test_caps_reports_per_ip(self):
        statuses = [csp_report(_post('{}')).status_code for _ in range(3)]
        self.assertEqual(statuses, [204, 204, 429])


class UrlWiringTest(TestCase):
    def test_included_urls_route_to_the_views(self):
        from django.urls import reverse

        self.assertEqual(reverse('nai_security:csp_report'), '/security/csp-report/')
        response = self.client.post('/security/csp-report/', '{}', content_type='application/csp-report')
        self.assertEqual(response.status_code, 204)
        self.assertEqual(self.client.get('/security/csp-report/').status_code, 405)
        self.assertEqual(self.client.get('/.well-known/security.txt').status_code, 404)


class SecurityTxtTest(TestCase):
    def test_not_found_until_configured(self):
        self.assertEqual(security_txt(RequestFactory().get('/.well-known/security.txt')).status_code, 404)

    @override_settings(NAI_SECURITY_SECURITY_TXT={'Contact': ['mailto:a@ex.com', 'https://ex.com/sec'],
                                                  'Expires': datetime(2027, 6, 1, tzinfo=UTC)})  # fmt: skip
    def test_renders_rfc_9116_fields(self):
        response = security_txt(RequestFactory().get('/.well-known/security.txt'))
        self.assertEqual(response['Content-Type'], 'text/plain; charset=utf-8')
        self.assertEqual(
            response.content.decode(),
            'Contact: mailto:a@ex.com\nContact: https://ex.com/sec\nExpires: 2027-06-01T00:00:00Z\n',
        )


def _ids(results):
    return [w.id for w in results]


class HardeningChecksTest(TestCase):
    def test_w012_flags_unsafe_inline_without_a_nonce(self):
        with override_settings(SECURE_CSP={'script-src': ["'self'", "'unsafe-inline'"]}):
            self.assertEqual(_ids(checks_csp.check_weak_content_security_policy(None)), ['nai_security.W012'])
        with override_settings(SECURE_CSP={'script-src': ["'self'", "'unsafe-inline'", "'nonce-abc'"]}):
            self.assertEqual(checks_csp.check_weak_content_security_policy(None), [])
        with override_settings(SECURE_CSP={'default-src': ['*']}):
            self.assertEqual(len(checks_csp.check_weak_content_security_policy(None)), 1)

    def test_w013_security_txt_dates(self):
        now = datetime.now(UTC)
        for expires, fires in ((now - timedelta(days=1), True), (now + timedelta(days=400), True),
                               (now + timedelta(days=90), False)):  # fmt: skip
            with override_settings(NAI_SECURITY_SECURITY_TXT={'Contact': 'mailto:a@ex.com', 'Expires': expires}):
                self.assertEqual(bool(checks_hardening.check_security_txt(None)), fires)

    def test_w014_celery_pickle(self):
        with override_settings(CELERY_ACCEPT_CONTENT=['json', 'pickle']):
            self.assertEqual(_ids(checks_hardening.check_celery_pickle(None)), ['nai_security.W014'])
        self.assertEqual(checks_hardening.check_celery_pickle(None), [])

    def test_w015_legacy_cookie_salt(self):
        with override_settings(SIGNED_COOKIE_LEGACY_SALT_FALLBACK=True):
            self.assertEqual(bool(checks_hardening.check_legacy_cookie_salt(None)), django.VERSION >= (6, 1))

    def test_w016_without_an_mfa_app(self):
        User.objects.create_user('staff', password='x', is_staff=True)
        self.assertEqual(_ids(checks_hardening.check_staff_mfa(None)), ['nai_security.W016'])

    def test_w017_without_a_500_page(self):
        self.assertEqual(_ids(checks_hardening.check_custom_500(None)), ['nai_security.W017'])


class CheckRegistryTest(TestCase):
    def test_every_new_check_runs_with_deploy_only(self):
        from django.core.checks import registry

        new = (checks_csp.check_weak_content_security_policy, checks_hardening.check_security_txt,
               checks_hardening.check_celery_pickle, checks_hardening.check_legacy_cookie_salt,
               checks_hardening.check_staff_mfa, checks_hardening.check_custom_500)  # fmt: skip
        for check in new:
            with self.subTest(check=check.__name__):
                self.assertIn(check, registry.registry.get_checks(include_deployment_checks=True))
                self.assertNotIn(check, registry.registry.get_checks())
