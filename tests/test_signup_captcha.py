from unittest import mock

import requests
from django.test import TestCase, override_settings

from nai_security.models import SecurityLog
from nai_security.services.auto_blocker import AutoBlocker
from nai_security.signup import CaptchaResult, VelocityDecision, captcha_required, verify_captcha
from tests._response import configure
from tests._v240 import FakeResponse

IP = '203.0.113.9'
TOKEN = 'token-from-the-widget'
POST = 'nai_security.signup.captcha.requests.post'
KEYS = {'NAI_SECURITY_TURNSTILE_SECRET_KEY': 'secret-value'}


class CustomProvider:
    def verify(self, token, ip):
        return CaptchaResult(token == 'good')


@override_settings(**KEYS)
class VerifyCaptchaTest(TestCase):
    def test_a_valid_token_passes_and_sends_ip_and_idempotency_key(self):
        with mock.patch(POST, return_value=FakeResponse({'success': True})) as post:
            self.assertTrue(verify_captcha(TOKEN, IP).success)
        data = post.call_args.kwargs['data']
        self.assertEqual((data['secret'], data['response'], data['remoteip']), ('secret-value', TOKEN, IP))
        self.assertTrue(data['idempotency_key'])
        self.assertEqual(post.call_args.kwargs['timeout'], 10)

    def test_an_invalid_token_fails_and_logs_without_the_token(self):
        payload = {'success': False, 'error-codes': ['invalid-input-response']}
        with mock.patch(POST, return_value=FakeResponse(payload)):
            result = verify_captcha(TOKEN, IP)
        self.assertEqual((result.success, result.error_codes, result.unavailable),
                         (False, ('invalid-input-response',), False))  # fmt: skip
        row = SecurityLog.objects.get(action='CAPTCHA_FAIL')
        self.assertEqual(row.ip_address, IP)
        self.assertIn('invalid-input-response', row.details)
        self.assertNotIn(TOKEN, row.details)

    def test_an_empty_or_oversized_token_never_reaches_the_provider(self):
        with mock.patch(POST) as post:
            self.assertEqual(verify_captcha('', IP).error_codes, ('missing-input-response',))
            self.assertFalse(verify_captcha('x' * 2049, IP).success)
        post.assert_not_called()
        self.assertEqual(SecurityLog.objects.filter(action='CAPTCHA_FAIL').count(), 2)

    def test_a_network_error_is_retried_with_the_same_idempotency_key(self):
        replies = [requests.ConnectionError('down'), FakeResponse({'success': True})]
        with mock.patch(POST, side_effect=replies) as post:
            self.assertTrue(verify_captcha(TOKEN, IP).success)
        keys = {c.kwargs['data']['idempotency_key'] for c in post.call_args_list}
        self.assertEqual((post.call_count, len(keys)), (2, 1))

    def test_an_internal_error_is_retried(self):
        replies = [FakeResponse({'success': False, 'error-codes': ['internal-error']}), FakeResponse({'success': True})]
        with mock.patch(POST, side_effect=replies):
            self.assertTrue(verify_captcha(TOKEN, IP).success)

    def test_an_outage_fails_closed_or_open_as_configured(self):
        with mock.patch(POST, return_value=FakeResponse(status=503)) as post:
            self.assertFalse(verify_captcha(TOKEN, IP).success)
            self.assertEqual(post.call_count, 2)
            configure(captcha_fail_open=True)
            result = verify_captcha(TOKEN, IP)
        self.assertEqual((result.success, result.unavailable), (True, True))
        self.assertFalse(SecurityLog.objects.exists())

    @override_settings(NAI_SECURITY_CAPTCHA_HOSTNAMES=['signup.example.org'])
    def test_a_token_solved_on_another_hostname_fails(self):
        with mock.patch(POST, return_value=FakeResponse({'success': True, 'hostname': 'evil.example.net'})):
            self.assertEqual(verify_captcha(TOKEN, IP).error_codes, ('hostname-mismatch',))
        with mock.patch(POST, return_value=FakeResponse({'success': True, 'hostname': 'signup.example.org'})):
            self.assertTrue(verify_captcha(TOKEN, IP).success)

    def test_failures_count_toward_the_ip_auto_blocker(self):
        configure(auto_block_ip_threshold=3)
        with mock.patch(POST, return_value=FakeResponse({'success': False, 'error-codes': ['timeout-or-duplicate']})):
            for _ in range(3):
                verify_captcha(TOKEN, IP)
        self.assertTrue(AutoBlocker.check_and_block_ip(IP))

    @override_settings(NAI_SECURITY_CAPTCHA_PROVIDER='tests.test_signup_captcha.CustomProvider')
    def test_a_custom_provider_replaces_turnstile(self):
        with mock.patch(POST) as post:
            self.assertTrue(verify_captcha('good', IP).success)
            self.assertFalse(verify_captcha('bad', IP).success)
        post.assert_not_called()


class CaptchaRequiredTest(TestCase):
    def test_off_by_default(self):
        self.assertFalse(captcha_required(VelocityDecision.CAPTCHA))

    def test_on_velocity_asks_only_after_a_trip(self):
        configure(captcha_enabled=True)
        self.assertTrue(captcha_required(VelocityDecision.CAPTCHA))
        self.assertFalse(captcha_required(VelocityDecision.ALLOW))
        self.assertFalse(captcha_required())

    def test_always_asks_every_signup(self):
        configure(captcha_enabled=True, captcha_mode='always')
        self.assertTrue(captcha_required())


class CaptchaCheckTest(TestCase):
    def _ids(self):
        from nai_security.checks_signup import check_captcha_secret

        return [w.id for w in check_captcha_secret(None)]

    @override_settings(NAI_SECURITY_TURNSTILE_SECRET_KEY='')
    def test_warns_when_enabled_without_a_secret(self):
        self.assertEqual(self._ids(), [])
        configure(captcha_enabled=True)
        self.assertEqual(self._ids(), ['nai_security.W018'])

    @override_settings(**KEYS)
    def test_silent_with_a_secret(self):
        configure(captcha_enabled=True)
        self.assertEqual(self._ids(), [])
