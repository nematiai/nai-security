from datetime import timedelta
from io import StringIO
from unittest import mock

from django.core.cache import cache
from django.core.management import CommandError, call_command
from django.db import IntegrityError
from django.test import TestCase, override_settings
from django.utils import timezone

from nai_security.log_seal import SealChainRolledBack, _chain, seal_pending, verify
from nai_security.log_signing import MldsaSigner, get_verifiers
from nai_security.models import SecurityLog, SecurityLogSeal, SecuritySettings
from nai_security.tasks import cleanup_security_logs, seal_security_log
from tests.test_log_signing import needs_pq

KEY = 'k' * 32
SEED = '11' * 32


def _rows(n, age=timedelta(hours=1)):
    ids = [SecurityLog.log_event(ip_address='5.5.5.5', action='PATH_BLOCK', path=f'/p{i}').pk for i in range(n)]
    SecurityLog.objects.filter(pk__in=ids).update(created_at=timezone.now() - age)
    return ids


def _problems(**kwargs):
    return verify(get_verifiers(), **kwargs)[1]


@override_settings(NAI_SECURITY_LOG_SIGNING_KEY=KEY)
class SealTest(TestCase):
    def setUp(self):
        self.ids = _rows(5)
        self.assertEqual(seal_pending(), 1)

    def test_a_clean_log_verifies_from_row_one(self):
        self.assertEqual(verify(get_verifiers()), (1, []))
        self.assertEqual(SecurityLogSeal.objects.get().first_id, 1)

    @override_settings(NAI_SECURITY_LOG_SEAL_CHUNK_SIZE=7)
    def test_the_chunk_size_is_a_setting(self):
        with mock.patch('django.db.models.query.QuerySet.iterator', autospec=True, return_value=iter(())) as rows:
            _chain('0' * 64, 1, 5)
        self.assertEqual(rows.call_args.kwargs['chunk_size'], 7)

    def test_sealing_again_finds_nothing_new(self):
        self.assertEqual(seal_pending(), 0)

    def test_rows_still_settling_wait_for_the_next_run(self):
        _rows(2, age=timedelta(seconds=5))
        self.assertEqual(seal_pending(), 0)

    def test_new_rows_extend_the_chain_and_log_each_digest(self):
        _rows(3)
        with self.assertLogs('nai_security.log_seal', 'INFO') as logged:
            self.assertEqual(seal_pending(), 1)
        self.assertIn(SecurityLogSeal.objects.order_by('first_id').last().digest, logged.output[0])
        self.assertEqual(_problems(), [])

    def test_an_edited_row_is_reported(self):
        SecurityLog.objects.filter(pk=self.ids[2]).update(ip_address='1.1.1.1')
        self.assertIn('rows were edited', _problems()[0])

    def test_a_deleted_row_is_reported(self):
        SecurityLog.objects.filter(pk=self.ids[2]).delete()
        self.assertIn('sealed 5 rows, found 4', _problems()[0])

    def test_a_row_inserted_with_a_sealed_id_is_reported(self):
        SecurityLog.objects.filter(pk=self.ids[2]).delete()
        SecurityLogSeal.objects.all().delete()
        cache.clear()
        seal_pending()
        SecurityLog.objects.create(pk=self.ids[2], ip_address='1.1.1.1', action='IP_BLOCK', path='/')
        self.assertIn('deleted or inserted', _problems()[0])

    def test_a_recomputed_digest_without_the_key_fails_the_signature(self):
        SecurityLog.objects.filter(pk=self.ids[0]).update(path='/clean')
        seal = SecurityLogSeal.objects.get()
        SecurityLogSeal.objects.update(digest=_chain(seal.previous_digest, seal.first_id, seal.last_id)[0])
        self.assertEqual(len(_problems()), 1)
        self.assertIn('bad signature', _problems()[0])

    def test_a_backdated_seal_fails_the_signature(self):
        SecurityLogSeal.objects.update(created_at=timezone.now() - timedelta(days=400))
        self.assertIn('bad signature', _problems()[0])

    def test_a_garbled_digest_is_reported_not_raised(self):
        SecurityLogSeal.objects.update(previous_digest='zz')
        self.assertIn('not hex', _problems()[-1])

    def test_removing_the_first_or_a_middle_seal_breaks_the_chain(self):
        for _ in range(2):
            _rows(2)
            seal_pending()
        SecurityLogSeal.objects.order_by('first_id')[1].delete()
        self.assertIn('a seal was deleted or replaced', _problems()[0])
        SecurityLogSeal.objects.order_by('first_id')[0].delete()
        self.assertIn('a seal was deleted or replaced', _problems()[0])

    def test_a_rolled_back_chain_is_not_resealed(self):
        SecurityLogSeal.objects.all().delete()
        SecurityLog.objects.filter(pk=self.ids[0]).update(details='rewritten')
        with self.assertRaises(SealChainRolledBack):
            seal_pending()
        self.assertFalse(SecurityLogSeal.objects.exists())

    def test_a_pinned_head_catches_a_reseal_the_cache_missed(self):
        head = SecurityLogSeal.objects.get().digest
        SecurityLogSeal.objects.all().delete()
        SecurityLog.objects.filter(pk=self.ids[0]).update(details='rewritten')
        cache.clear()
        seal_pending()
        self.assertEqual(_problems(), [])
        self.assertIn('pinned head', _problems(expect_head=head)[0])

    def test_a_seal_with_no_key_for_its_algorithm_is_reported(self):
        self.assertIn('no key for it', verify({})[1][0])

    def test_a_concurrent_sealer_that_won_the_range_is_not_an_error(self):
        _rows(1)
        with mock.patch.object(SecurityLogSeal, 'save', side_effect=IntegrityError):
            self.assertEqual(seal_pending(), 0)

    def test_the_task_seals_and_reports_a_missing_key(self):
        _rows(1)
        self.assertEqual(seal_security_log(), {'sealed': 1})
        with override_settings(NAI_SECURITY_LOG_SIGNING_KEY=''):
            self.assertIn('error', seal_security_log())


@override_settings(NAI_SECURITY_LOG_SIGNING_KEY=KEY)
class RetentionTest(TestCase):
    def setUp(self):
        SecuritySettings.objects.update_or_create(pk=1, defaults={'log_retention_days': 1})
        _rows(5, age=timedelta(days=3))
        with mock.patch('nai_security.log_seal.timezone.now', return_value=timezone.now() - timedelta(days=2)):
            seal_pending()

    def test_whole_aged_seals_go_and_the_seal_stays(self):
        self.assertEqual(cleanup_security_logs()['deleted'], 5)
        self.assertTrue(SecurityLogSeal.objects.exists())
        self.assertEqual(_problems(retention_days=1), [])

    def test_rows_removed_inside_the_auditors_window_are_reported(self):
        cleanup_security_logs()
        self.assertIn('found 0', _problems(retention_days=90)[0])
        self.assertIn('found 0', _problems()[0])

    def test_a_seal_newer_than_the_cutoff_keeps_its_rows(self):
        _rows(2, age=timedelta(days=2))
        seal_pending()
        self.assertEqual(cleanup_security_logs()['deleted'], 5)
        self.assertEqual(SecurityLog.objects.count(), 2)

    def test_unsealed_rows_past_the_newest_seal_still_expire(self):
        _rows(2, age=timedelta(days=3))
        self.assertEqual(cleanup_security_logs()['deleted'], 7)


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
