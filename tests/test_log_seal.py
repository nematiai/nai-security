from datetime import timedelta
from unittest import mock

from django.core.cache import cache
from django.db import IntegrityError
from django.test import TestCase, override_settings
from django.utils import timezone

from nai_security.log_seal import SealChainRolledBack, _chain, seal_pending, verify
from nai_security.log_signing import get_verifiers
from nai_security.models import SecurityLog, SecurityLogSeal
from nai_security.tasks import seal_security_log
from tests._log_seal import KEY, _problems, _rows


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
