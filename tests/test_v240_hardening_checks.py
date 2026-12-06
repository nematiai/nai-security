from datetime import UTC, datetime, timedelta

import django
from django.test import TestCase, override_settings

from nai_security import checks_csp, checks_hardening
from tests._checks_helpers import ids as _ids
from tests._middleware_base import User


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
