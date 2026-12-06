from unittest import mock

import requests
from django.test import TestCase, override_settings

from nai_security.models import SecurityLog, SecuritySettings
from nai_security.signup import verify_captcha
from tests._v240 import FakeResponse
from tests.test_signup_captcha import IP, KEYS, POST, TOKEN

LOGGER = 'nai_security.signup.captcha'


def fail_open(value=True):
    SecuritySettings.objects.update_or_create(pk=1, defaults={'captcha_fail_open': value})


def reply(*codes):
    return FakeResponse({'success': False, 'error-codes': list(codes)})


OUTAGES = {
    'network': requests.ConnectionError('down'),
    '5xx': FakeResponse(status=502),
    'internal-error': reply('internal-error'),
    'unparseable': FakeResponse(text='<html>'),
}
HOSTNAMES = (('signup.example.org', True), ('example.org', False), ('e.org', False), (None, False))


class RaisingProvider:
    def verify(self, token, ip):
        raise RuntimeError('provider bug')


@override_settings(**KEYS)
class MisconfiguredFailsClosedTest(TestCase):
    """Our own secret, request or provider is wrong: never passed by captcha_fail_open, never the visitor's fault."""

    def setUp(self):
        fail_open()

    def assert_closed(self, result, logs):
        self.assertEqual((result.success, result.unavailable, result.misconfigured), (False, False, True))
        self.assertFalse(SecurityLog.objects.exists())
        self.assertEqual(len(logs.output), 1)
        for secret in (TOKEN, KEYS['NAI_SECURITY_TURNSTILE_SECRET_KEY']):
            self.assertNotIn(secret, logs.output[0])

    def test_our_error_codes(self):
        for codes in (['missing-input-secret'], ['invalid-input-secret'], ['bad-request'],
                      ['invalid-input-secret', 'timeout-or-duplicate']):  # fmt: skip
            with self.subTest(codes=codes), mock.patch(POST, return_value=reply(*codes)) as post:
                with self.assertLogs(LOGGER, 'ERROR') as logs:
                    self.assert_closed(verify_captcha(TOKEN, IP), logs)
                self.assertEqual(post.call_count, 1)
                self.assertIn(codes[0], logs.output[0])

    def test_a_4xx_is_not_retried(self):
        with mock.patch(POST, return_value=FakeResponse(status=403)) as post, self.assertLogs(LOGGER, 'ERROR') as logs:
            self.assert_closed(verify_captcha(TOKEN, IP), logs)
        self.assertEqual(post.call_count, 1)

    @override_settings(NAI_SECURITY_TURNSTILE_SECRET_KEY='')
    def test_no_secret_makes_no_call(self):
        with mock.patch(POST) as post, self.assertLogs(LOGGER, 'ERROR') as logs:
            self.assert_closed(verify_captcha(TOKEN, IP), logs)
        post.assert_not_called()

    @override_settings(NAI_SECURITY_CAPTCHA_PROVIDER='tests.test_signup_captcha_errors.RaisingProvider')
    def test_a_provider_that_raises(self):
        with self.assertLogs(LOGGER, 'ERROR') as logs:
            self.assert_closed(verify_captcha(TOKEN, IP), logs)

    @override_settings(NAI_SECURITY_CAPTCHA_PROVIDER='tests.no_such_module.Provider')
    def test_a_provider_that_cannot_be_imported(self):
        with self.assertLogs(LOGGER, 'ERROR') as logs:
            self.assert_closed(verify_captcha(TOKEN, IP), logs)


@override_settings(**KEYS)
class OutageFollowsFailOpenTest(TestCase):
    def test_each_outage_is_retried_and_fails_closed_or_open_as_configured(self):
        for name, outage in OUTAGES.items():
            with self.subTest(name), mock.patch(POST, side_effect=[outage] * 4) as post:
                fail_open(False)
                closed = verify_captcha(TOKEN, IP)
                fail_open()
                opened = verify_captcha(TOKEN, IP)
            self.assertEqual((closed.success, closed.unavailable, closed.misconfigured), (False, True, False))
            self.assertEqual((opened.success, opened.unavailable), (True, True))
            self.assertEqual(post.call_count, 4)
        self.assertFalse(SecurityLog.objects.exists())


@override_settings(**KEYS)
class VisitorErrorTest(TestCase):
    def test_visitor_errors_are_logged_and_never_fail_open(self):
        fail_open()
        for code in ('missing-input-response', 'invalid-input-response', 'timeout-or-duplicate'):
            with self.subTest(code), mock.patch(POST, return_value=reply(code)):
                result = verify_captcha(TOKEN, IP)
            self.assertEqual((result.success, result.unavailable, result.misconfigured), (False, False, False))
        self.assertEqual(SecurityLog.objects.filter(action='CAPTCHA_FAIL').count(), 3)

    @override_settings(NAI_SECURITY_CAPTCHA_HOSTNAMES='signup.example.org')
    def test_a_string_setting_is_one_hostname_matched_exactly(self):
        for hostname, success in HOSTNAMES:
            payload = {'success': True, 'hostname': hostname}
            with self.subTest(hostname), mock.patch(POST, return_value=FakeResponse(payload)):
                self.assertEqual(verify_captcha(TOKEN, IP).success, success)
