from io import StringIO

from django.core.management import CommandError, call_command
from django.test import TestCase, override_settings

from nai_security.log_signing import MldsaSigner
from nai_security.models import SecurityLog, SecurityLogSeal
from tests._log_seal import KEY, SEED, _rows
from tests.test_log_signing import needs_pq


@override_settings(NAI_SECURITY_LOG_MLDSA_SEED=SEED)
class CommandTest(TestCase):
    @needs_pq
    def test_seal_then_verify_with_only_the_public_key(self):
        _rows(3)
        call_command('seal_security_log', stdout=StringIO())
        public = StringIO()
        call_command('seal_security_log', '--public-key', stdout=public)
        out = StringIO()
        with override_settings(NAI_SECURITY_LOG_MLDSA_SEED=''):
            call_command('verify_security_log', '--public-key', public.getvalue().strip(), stdout=out)
        self.assertIn('1 seal(s) verified', out.getvalue())
        self.assertEqual(SecurityLogSeal.objects.get().algorithm, MldsaSigner.algorithm)

    @needs_pq
    def test_verify_fails_on_tampering(self):
        _rows(3)
        call_command('seal_security_log', stdout=StringIO())
        SecurityLog.objects.update(details='x')
        with self.assertRaisesMessage(CommandError, '1 problem(s)'):
            call_command('verify_security_log', stdout=StringIO(), stderr=StringIO())

    @needs_pq
    def test_seal_refuses_a_rolled_back_chain(self):
        _rows(3)
        call_command('seal_security_log', stdout=StringIO())
        SecurityLogSeal.objects.all().delete()
        with self.assertRaisesMessage(CommandError, 'run verify_security_log'):
            call_command('seal_security_log', stdout=StringIO())

    @override_settings(NAI_SECURITY_LOG_MLDSA_SEED='', NAI_SECURITY_LOG_SIGNING_KEY=KEY)
    def test_hmac_seals_have_no_public_key(self):
        with self.assertRaisesMessage(CommandError, 'no public key'):
            call_command('seal_security_log', '--public-key', stdout=StringIO())

    @override_settings(NAI_SECURITY_LOG_MLDSA_SEED='')
    def test_seal_without_a_key_is_a_command_error(self):
        with self.assertRaises(CommandError):
            call_command('seal_security_log', stdout=StringIO())
