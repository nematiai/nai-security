from datetime import timedelta

from django.core.cache import cache
from django.utils import timezone

from nai_security.models import BlockedCountry, BlockedIP, SecurityLog, SecuritySettings
from nai_security.services.auto_blocker import AutoBlocker
from tests._auto_blocker_base import AutoBlockerBaseTest

# ------------------------------------------------------------------
# Country auto-blocking / flagging
# ------------------------------------------------------------------


class CheckAndFlagCountryTest(AutoBlockerBaseTest):
    def test_flags_country_when_auto_block_disabled(self):
        self._create_events('1.1.1.1', 100, country_code='CN')
        result = AutoBlocker.check_and_flag_country('CN')
        self.assertTrue(result)
        # Should be flagged but NOT active (auto_block_country_enabled=False)
        country = BlockedCountry.objects.get(code='CN')
        self.assertFalse(country.is_active)

    def test_blocks_country_when_auto_block_enabled(self):
        settings = SecuritySettings.get_settings()
        settings.auto_block_country_enabled = True
        settings.save()
        cache.clear()

        self._create_events('1.1.1.1', 100, country_code='CN')
        result = AutoBlocker.check_and_flag_country('CN')
        self.assertTrue(result)
        country = BlockedCountry.objects.get(code='CN')
        self.assertTrue(country.is_active)
        self.assertTrue(country.is_auto_blocked)

    def test_auto_blocks_a_country_already_flagged_for_review(self):
        """code is unique — the inactive flagged row must be revived, not re-created."""
        self._create_events('1.1.1.1', 100, country_code='CN')
        self.assertTrue(AutoBlocker.check_and_flag_country('CN'))
        self.assertFalse(BlockedCountry.objects.get(code='CN').is_active)

        settings = SecuritySettings.get_settings()
        settings.auto_block_country_enabled = True
        settings.save()
        cache.clear()

        self.assertTrue(AutoBlocker.check_and_flag_country('CN'))
        self.assertEqual(BlockedCountry.objects.filter(code='CN').count(), 1)
        country = BlockedCountry.objects.get(code='CN')
        self.assertTrue(country.is_active)
        self.assertTrue(country.is_auto_blocked)

    def test_does_not_flag_below_threshold(self):
        self._create_events('1.1.1.1', 50, country_code='CN')
        result = AutoBlocker.check_and_flag_country('CN')
        self.assertFalse(result)

    def test_does_not_double_block_country(self):
        BlockedCountry.objects.create(code='CN', is_active=True)
        self._create_events('1.1.1.1', 100, country_code='CN')
        result = AutoBlocker.check_and_flag_country('CN')
        self.assertFalse(result)

    def test_empty_country_code_skipped(self):
        result = AutoBlocker.check_and_flag_country('')
        self.assertFalse(result)

    def test_logs_auto_block_country_event(self):
        settings = SecuritySettings.get_settings()
        settings.auto_block_country_enabled = True
        settings.save()
        cache.clear()

        self._create_events('1.1.1.1', 100, country_code='RU')
        AutoBlocker.check_and_flag_country('RU')
        self.assertTrue(SecurityLog.objects.filter(action='AUTO_BLOCK_COUNTRY').exists())


# ------------------------------------------------------------------
# process_recent_events
# ------------------------------------------------------------------


class ProcessRecentEventsTest(AutoBlockerBaseTest):
    def test_processes_and_blocks(self):
        self._create_events('6.6.6.6', 15)
        self._create_events('7.7.7.7', 3)
        result = AutoBlocker.process_recent_events()
        self.assertEqual(result['blocked_ips'], 1)
        self.assertTrue(BlockedIP.objects.filter(ip_address='6.6.6.6').exists())
        self.assertFalse(BlockedIP.objects.filter(ip_address='7.7.7.7').exists())

    def test_returns_zero_when_no_threats(self):
        result = AutoBlocker.process_recent_events()
        self.assertEqual(result['blocked_ips'], 0)
        self.assertEqual(result['flagged_countries'], 0)


# ------------------------------------------------------------------
# cleanup_expired_blocks
# ------------------------------------------------------------------


class CleanupExpiredBlocksTest(AutoBlockerBaseTest):
    def test_deactivates_expired_blocks(self):
        BlockedIP.objects.create(
            ip_address='1.1.1.1',
            is_active=True,
            expires_at=timezone.now() - timedelta(hours=1),
        )
        BlockedIP.objects.create(
            ip_address='2.2.2.2',
            is_active=True,
            expires_at=timezone.now() + timedelta(hours=1),
        )
        count = AutoBlocker.cleanup_expired_blocks()
        self.assertEqual(count, 1)
        self.assertFalse(BlockedIP.objects.get(ip_address='1.1.1.1').is_active)
        self.assertTrue(BlockedIP.objects.get(ip_address='2.2.2.2').is_active)

    def test_clears_the_middleware_cache_for_expired_blocks(self):
        """The bulk .update() skips BlockedIP.save(), so the key must be dropped here."""
        BlockedIP.objects.create(
            ip_address='1.1.1.1',
            is_active=True,
            expires_at=timezone.now() - timedelta(hours=1),
        )
        cache.set('sec_blocked_ip:1.1.1.1', True, 300)
        AutoBlocker.cleanup_expired_blocks()
        self.assertIsNone(cache.get('sec_blocked_ip:1.1.1.1'))

    def test_permanent_blocks_not_cleaned(self):
        BlockedIP.objects.create(
            ip_address='3.3.3.3',
            is_active=True,
            expires_at=None,
        )
        count = AutoBlocker.cleanup_expired_blocks()
        self.assertEqual(count, 0)
        self.assertTrue(BlockedIP.objects.get(ip_address='3.3.3.3').is_active)

    def test_returns_zero_when_nothing_expired(self):
        count = AutoBlocker.cleanup_expired_blocks()
        self.assertEqual(count, 0)
