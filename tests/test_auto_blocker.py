from datetime import timedelta

from django.core.cache import cache
from django.utils import timezone

from nai_security.models import BlockedIP, SecurityLog, SecuritySettings, WhitelistedIP
from nai_security.services.auto_blocker import AutoBlocker
from tests._auto_blocker_base import AutoBlockerBaseTest

# ------------------------------------------------------------------
# IP auto-blocking
# ------------------------------------------------------------------


class CheckAndBlockIPTest(AutoBlockerBaseTest):
    def test_blocks_ip_above_threshold(self):
        self._create_events('6.6.6.6', 10)
        result = AutoBlocker.check_and_block_ip('6.6.6.6')
        self.assertTrue(result)
        self.assertTrue(BlockedIP.objects.filter(ip_address='6.6.6.6', is_auto_blocked=True).exists())

    def test_does_not_block_below_threshold(self):
        self._create_events('6.6.6.6', 5)
        result = AutoBlocker.check_and_block_ip('6.6.6.6')
        self.assertFalse(result)
        self.assertFalse(BlockedIP.objects.filter(ip_address='6.6.6.6').exists())

    def test_reblocks_an_expired_ip(self):
        """ip_address is unique — a second block of the same address must not raise."""
        self._create_events('6.6.6.6', 10)
        BlockedIP.objects.create(ip_address='6.6.6.6', is_active=False, is_auto_blocked=True)
        self.assertTrue(AutoBlocker.check_and_block_ip('6.6.6.6'))
        self.assertEqual(BlockedIP.objects.filter(ip_address='6.6.6.6').count(), 1)
        self.assertTrue(BlockedIP.objects.get(ip_address='6.6.6.6').is_active)

    def test_never_blocks_a_whitelisted_ip(self):
        self._create_events('6.6.6.6', 50)
        WhitelistedIP.objects.create(ip_address='6.6.6.6', is_active=True)
        self.assertFalse(AutoBlocker.check_and_block_ip('6.6.6.6'))
        self.assertFalse(BlockedIP.objects.filter(ip_address='6.6.6.6').exists())

    def test_does_not_double_block(self):
        self._create_events('6.6.6.6', 10)
        BlockedIP.objects.create(ip_address='6.6.6.6', is_active=True)
        result = AutoBlocker.check_and_block_ip('6.6.6.6')
        self.assertFalse(result)
        self.assertEqual(BlockedIP.objects.filter(ip_address='6.6.6.6').count(), 1)

    def test_sets_expiry_when_duration_nonzero(self):
        self._create_events('6.6.6.6', 10)
        AutoBlocker.check_and_block_ip('6.6.6.6')
        blocked = BlockedIP.objects.get(ip_address='6.6.6.6')
        self.assertIsNotNone(blocked.expires_at)
        # Should be ~24h from now
        diff = blocked.expires_at - timezone.now()
        self.assertTrue(timedelta(hours=23) < diff < timedelta(hours=25))

    def test_permanent_block_when_duration_zero(self):
        settings = SecuritySettings.get_settings()
        settings.auto_block_ip_duration_hours = 0
        settings.save()
        cache.clear()

        self._create_events('6.6.6.6', 10)
        AutoBlocker.check_and_block_ip('6.6.6.6')
        blocked = BlockedIP.objects.get(ip_address='6.6.6.6')
        self.assertIsNone(blocked.expires_at)

    def test_logs_auto_block_event(self):
        self._create_events('6.6.6.6', 10)
        AutoBlocker.check_and_block_ip('6.6.6.6')
        self.assertTrue(SecurityLog.objects.filter(action='AUTO_BLOCK_IP').exists())

    def test_disabled_threshold_does_not_block(self):
        settings = SecuritySettings.get_settings()
        settings.auto_block_ip_threshold = 0
        settings.save()
        cache.clear()

        self._create_events('6.6.6.6', 50)
        result = AutoBlocker.check_and_block_ip('6.6.6.6')
        self.assertFalse(result)
