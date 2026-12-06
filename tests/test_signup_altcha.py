import datetime
from unittest import mock

from altcha import Challenge, Payload, create_challenge, solve_challenge
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.utils import timezone

from nai_security.checks_signup import check_altcha_dependency
from nai_security.models import SecurityLog
from nai_security.signup import verify_captcha
from nai_security.signup.altcha import _secret
from tests._checks_helpers import ids
from tests._response import configure

IP = '203.0.113.9'
URL = '/security/altcha/challenge/'


def solved(challenge: Challenge) -> str:
    return Payload(challenge, solve_challenge(challenge)).to_base64()


def signed(minutes: int, secret: str) -> Challenge:
    expires = timezone.now() + datetime.timedelta(minutes=minutes)
    return create_challenge(algorithm='PBKDF2/SHA-256', cost=10, expires_at=expires, hmac_secret=secret)


@override_settings(NAI_SECURITY_CAPTCHA_PROVIDER='altcha')
class AltchaTest(TestCase):
    def setUp(self):
        cache.clear()
        configure(captcha_enabled=True, altcha_cost=10, altcha_expire_minutes=5)

    def puzzle(self) -> Challenge:
        response = self.client.get(URL)
        self.assertEqual((response.status_code, response['Cache-Control']), (200, 'no-store'))
        return Challenge.from_dict(response.json())

    def test_a_puzzle_from_the_endpoint_passes_once(self):
        token = solved(self.puzzle())
        self.assertTrue(verify_captcha(token, IP).success)
        again = verify_captcha(token, IP)
        self.assertEqual((again.success, again.error_codes), (False, ('timeout-or-duplicate',)))
        self.assertEqual(SecurityLog.objects.filter(action='CAPTCHA_FAIL', ip_address=IP).count(), 1)

    def test_the_admin_cost_and_expiry_shape_the_puzzle(self):
        parameters = self.puzzle().parameters.to_dict()
        self.assertEqual(parameters['cost'], 10)
        self.assertAlmostEqual(parameters['expiresAt'], timezone.now().timestamp() + 300, delta=5)

    def test_a_puzzle_signed_with_another_key_is_refused(self):
        result = verify_captcha(solved(signed(5, 'not-our-key')), IP)
        self.assertEqual((result.success, result.error_codes), (False, ('invalid-input-response',)))

    def test_an_expired_puzzle_is_refused(self):
        result = verify_captcha(solved(signed(-1, _secret())), IP)
        self.assertEqual((result.success, result.error_codes), (False, ('expired',)))

    def test_garbage_is_refused_without_raising(self):
        for token in ('x', 'bm90anNvbg==', 'e30=', 'W10=', 'bnVsbA==', 'eyJjaGFsbGVuZ2UiOiAxfQ=='):
            with self.subTest(token=token):
                self.assertEqual(verify_captcha(token, IP).error_codes, ('invalid-input-response',))

    def test_a_cache_outage_follows_fail_open(self):
        token = solved(self.puzzle())
        with mock.patch('nai_security.signup.altcha.cache.add', side_effect=ConnectionError):
            closed = verify_captcha(token, IP)
            configure(captcha_fail_open=True)
            opened = verify_captcha(token, IP)
        self.assertEqual((closed.success, closed.unavailable, opened.success), (False, True, True))

    def test_the_endpoint_takes_only_get(self):
        self.assertEqual(self.client.post(URL).status_code, 405)

    def test_w027_fires_only_without_the_package(self):
        self.assertEqual(check_altcha_dependency(None), [])
        with mock.patch.dict('sys.modules', {'altcha': None}):
            self.assertEqual(ids(check_altcha_dependency(None)), ['nai_security.W027'])


class AltchaOffTest(TestCase):
    def test_the_endpoint_is_404_unless_altcha_is_the_provider(self):
        self.assertEqual(self.client.get(URL).status_code, 404)

    def test_w027_is_silent_for_another_provider(self):
        configure(captcha_enabled=True)
        with mock.patch.dict('sys.modules', {'altcha': None}):
            self.assertEqual(check_altcha_dependency(None), [])
