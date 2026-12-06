from django.test import SimpleTestCase, override_settings

from nai_security.checks import (
    check_forwarded_host,
    check_password_hasher,
    check_samesite_cookies,
    check_upload_limits,
)
from tests._checks_helpers import ids

PROXIED = {'NAI_SECURITY_TRUST_PROXY_HEADERS': 1, 'NAI_SECURITY_APPROVED_PROXIES': ['127.0.0.0/8']}


class UploadLimitsCheckTest(SimpleTestCase):
    def test_silent_on_django_defaults(self):
        self.assertEqual(check_upload_limits(None), [])

    @override_settings(DATA_UPLOAD_MAX_MEMORY_SIZE=None, DATA_UPLOAD_MAX_NUMBER_FILES=None)
    def test_flags_and_names_every_limit_turned_off(self):
        warnings = check_upload_limits(None)
        self.assertEqual(ids(warnings), ['nai_security.W023'])
        self.assertIn('DATA_UPLOAD_MAX_MEMORY_SIZE, DATA_UPLOAD_MAX_NUMBER_FILES are None', warnings[0].msg)

    @override_settings(DATA_UPLOAD_MAX_NUMBER_FIELDS=0)
    def test_zero_is_a_limit_not_off(self):
        self.assertEqual(check_upload_limits(None), [])


class PasswordHasherCheckTest(SimpleTestCase):
    @override_settings(PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'])
    def test_flags_a_fast_hasher_first(self):
        self.assertEqual(ids(check_password_hasher(None)), ['nai_security.W024'])

    @override_settings(
        PASSWORD_HASHERS=[
            'django.contrib.auth.hashers.PBKDF2PasswordHasher',
            'django.contrib.auth.hashers.MD5PasswordHasher',
        ]
    )
    def test_a_weak_hasher_kept_only_to_verify_old_hashes_is_fine(self):
        self.assertEqual(check_password_hasher(None), [])

    @override_settings(PASSWORD_HASHERS=[])
    def test_silent_on_an_empty_list(self):
        self.assertEqual(check_password_hasher(None), [])


class SameSiteCheckTest(SimpleTestCase):
    def test_silent_on_django_defaults(self):
        self.assertEqual(check_samesite_cookies(None), [])

    def test_flags_none_in_any_spelling_and_false(self):
        for value in ('None', 'none', False, None):
            with self.subTest(value=value), override_settings(SESSION_COOKIE_SAMESITE=value):
                warnings = check_samesite_cookies(None)
                self.assertEqual(ids(warnings), ['nai_security.W025'])
                self.assertIn('SESSION_COOKIE_SAMESITE', warnings[0].msg)

    @override_settings(CSRF_COOKIE_SAMESITE='None', SESSION_COOKIE_SAMESITE='Strict')
    def test_checks_the_csrf_cookie_too(self):
        self.assertIn('CSRF_COOKIE_SAMESITE', check_samesite_cookies(None)[0].msg)


class ForwardedHostCheckTest(SimpleTestCase):
    def test_silent_when_off(self):
        self.assertEqual(check_forwarded_host(None), [])

    @override_settings(USE_X_FORWARDED_HOST=True)
    def test_flags_a_forwarded_host_with_no_proxy_configured(self):
        self.assertEqual(ids(check_forwarded_host(None)), ['nai_security.W026'])

    @override_settings(USE_X_FORWARDED_HOST=True, NAI_SECURITY_TRUST_PROXY_HEADERS=1, NAI_SECURITY_APPROVED_PROXIES=[])
    def test_flags_a_proxy_count_without_an_approved_network(self):
        self.assertEqual(ids(check_forwarded_host(None)), ['nai_security.W026'])

    @override_settings(USE_X_FORWARDED_HOST=True, **PROXIED)
    def test_silent_behind_a_trusted_proxy(self):
        self.assertEqual(check_forwarded_host(None), [])
