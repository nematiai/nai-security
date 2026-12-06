from importlib.util import find_spec
from unittest import skipUnless

from django.core.exceptions import ImproperlyConfigured
from django.test import SimpleTestCase, override_settings

from nai_security.log_signing import HmacSigner, MldsaSigner, get_signer, get_verifiers

needs_pq = skipUnless(find_spec('cryptography') is not None, 'needs nai-security[pq]')

KEY = 'k' * 32
SEED = '11' * 32


class HmacSignerTest(SimpleTestCase):
    def test_round_trip(self):
        signer = HmacSigner(KEY)
        self.assertTrue(signer.verify(signer.sign(b'm'), b'm'))

    def test_a_changed_message_or_key_fails(self):
        signature = HmacSigner(KEY).sign(b'm')
        self.assertFalse(HmacSigner(KEY).verify(signature, b'x'))
        self.assertFalse(HmacSigner('j' * 32).verify(signature, b'm'))

    def test_a_short_key_is_refused(self):
        with self.assertRaisesMessage(ImproperlyConfigured, '32 characters'):
            HmacSigner('short')


@needs_pq
class MldsaSignerTest(SimpleTestCase):
    def test_the_public_key_alone_verifies(self):
        signer = MldsaSigner(seed_hex=SEED)
        verifier = MldsaSigner(public_key_hex=signer.public_key_hex())
        self.assertEqual(len(bytes.fromhex(signer.public_key_hex())), 1952)
        self.assertTrue(verifier.verify(signer.sign(b'm'), b'm'))

    def test_a_changed_message_or_garbage_signature_fails(self):
        signer = MldsaSigner(seed_hex=SEED)
        self.assertFalse(signer.verify(signer.sign(b'm'), b'x'))
        self.assertFalse(signer.verify('not base64!', b'm'))

    def test_a_public_key_cannot_sign(self):
        verifier = MldsaSigner(public_key_hex=MldsaSigner(seed_hex=SEED).public_key_hex())
        with self.assertRaises(ImproperlyConfigured):
            verifier.sign(b'm')

    def test_a_bad_seed_is_a_configuration_error(self):
        with self.assertRaisesMessage(ImproperlyConfigured, '64 hex characters'):
            MldsaSigner(seed_hex='abc')


class SelectionTest(SimpleTestCase):
    @needs_pq
    @override_settings(NAI_SECURITY_LOG_MLDSA_SEED=SEED, NAI_SECURITY_LOG_SIGNING_KEY=KEY)
    def test_ml_dsa_wins_when_both_keys_are_set(self):
        self.assertEqual(get_signer().algorithm, 'ml-dsa-65')
        self.assertEqual(set(get_verifiers()), {'ml-dsa-65', 'hmac-sha256'})

    @override_settings(NAI_SECURITY_LOG_SIGNING_KEY=KEY)
    def test_hmac_without_a_seed(self):
        self.assertEqual(get_signer().algorithm, 'hmac-sha256')

    def test_no_key_is_a_configuration_error(self):
        with self.assertRaisesMessage(ImproperlyConfigured, 'NAI_SECURITY_LOG_MLDSA_SEED'):
            get_signer()

    @needs_pq
    @override_settings(NAI_SECURITY_LOG_SIGNING_KEY=KEY)
    def test_a_given_public_key_is_the_only_verifier(self):
        public = MldsaSigner(seed_hex=SEED).public_key_hex()
        self.assertEqual(set(get_verifiers(public)), {'ml-dsa-65'})
