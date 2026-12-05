from unittest.mock import patch

from django.core.checks import Info, Warning
from django.test import SimpleTestCase, override_settings

from nai_security.checks import check_quantum_vulnerable_jwt
from tests._checks_helpers import ids

JWT_STRATEGY = 'allauth.headless.tokens.strategies.jwt.JWTTokenStrategy'


def _installed(*names):
    return patch('nai_security.checks_jwt.apps.is_installed', new=lambda name: name in names)


@_installed()
class QuantumVulnerableJwtCheckTest(SimpleTestCase):
    def test_silent_without_any_jwt_library_configured(self):
        self.assertEqual(check_quantum_vulnerable_jwt(None), [])

    @override_settings(SIMPLE_JWT={'ALGORITHM': 'RS256'})
    def test_flags_simplejwt_signing_with_rsa(self):
        result = check_quantum_vulnerable_jwt(None)
        self.assertEqual(ids(result), ['nai_security.W011'])
        self.assertIsInstance(result[0], Warning)
        self.assertIn("SIMPLE_JWT['ALGORITHM'] = 'RS256'", result[0].msg)

    @override_settings(NINJA_JWT={'ALGORITHM': 'ES256'})
    def test_flags_ninja_jwt_signing_with_ecdsa(self):
        self.assertEqual(ids(check_quantum_vulnerable_jwt(None)), ['nai_security.W011'])

    @override_settings(SIMPLE_JWT={'ALGORITHM': 'EdDSA'}, NINJA_JWT={'ALGORITHM': 'PS512'})
    def test_flags_eddsa_and_rsa_pss(self):
        self.assertEqual(ids(check_quantum_vulnerable_jwt(None)), ['nai_security.W011'] * 2)

    @override_settings(SIMPLE_JWT={'ALGORITHM': 'HS512'}, NINJA_JWT={'SIGNING_KEY': 'x'})
    def test_silent_for_hmac_and_the_hs256_default(self):
        self.assertEqual(check_quantum_vulnerable_jwt(None), [])

    @override_settings(HEADLESS_TOKEN_STRATEGY=JWT_STRATEGY)
    def test_flags_allauth_headless_jwt_on_its_rs256_default(self):
        result = check_quantum_vulnerable_jwt(None)
        self.assertEqual(ids(result), ['nai_security.W011'])
        self.assertIn("HEADLESS_JWT_ALGORITHM = 'RS256'", result[0].msg)

    @override_settings(HEADLESS_TOKEN_STRATEGY=JWT_STRATEGY, HEADLESS_JWT_ALGORITHM='HS256')
    def test_silent_for_allauth_headless_jwt_on_hmac(self):
        self.assertEqual(check_quantum_vulnerable_jwt(None), [])

    @override_settings(HEADLESS_JWT_ALGORITHM='RS256')
    def test_silent_for_allauth_session_tokens(self):
        self.assertEqual(check_quantum_vulnerable_jwt(None), [])

    @override_settings(OAUTH2_PROVIDER={'OIDC_RSA_PRIVATE_KEY': '-----BEGIN PRIVATE KEY-----'})
    def test_informs_for_an_oauth_toolkit_rsa_key(self):
        result = check_quantum_vulnerable_jwt(None)
        self.assertEqual(ids(result), ['nai_security.I011'])
        self.assertIsInstance(result[0], Info)

    @override_settings(OAUTH2_PROVIDER={'OIDC_RSA_PRIVATE_KEY': ''})
    def test_silent_for_oauth_toolkit_without_oidc(self):
        self.assertEqual(check_quantum_vulnerable_jwt(None), [])


@_installed('allauth.idp.oidc')
class AllauthOidcProviderTest(SimpleTestCase):
    def test_informs_for_the_allauth_oidc_provider(self):
        result = check_quantum_vulnerable_jwt(None)
        self.assertEqual(ids(result), ['nai_security.I011'])
        self.assertIn('allauth.idp.oidc', result[0].msg)


class RegistrationTest(SimpleTestCase):
    def test_registered_as_a_deploy_check(self):
        from django.core.checks import registry

        names = {c.__name__ for c in registry.registry.get_checks(include_deployment_checks=True)}
        self.assertIn('check_quantum_vulnerable_jwt', names)
