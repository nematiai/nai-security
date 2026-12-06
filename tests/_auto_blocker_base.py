from django.core.cache import cache
from django.test import TestCase

from nai_security.models import BlockedIP, SecurityLog, SecuritySettings


class AutoBlockerBaseTest(TestCase):
    def setUp(self):
        cache.clear()
        SecuritySettings.objects.update_or_create(
            pk=1,
            defaults={
                'auto_block_ip_threshold': 10,
                'auto_block_ip_window_hours': 1,
                'auto_block_ip_duration_hours': 24,
                'auto_block_country_threshold': 100,
                'auto_block_country_window_hours': 24,
                'auto_block_country_enabled': False,
            },
        )

    def _create_events(self, ip, count, country_code=''):
        """Helper to create security log events."""
        for _ in range(count):
            SecurityLog.objects.create(
                ip_address=ip,
                action='IP_BLOCK',
                path='/test/',
                country_code=country_code,
            )


def _blocked(ip):
    return BlockedIP.objects.filter(ip_address=ip, is_active=True, is_auto_blocked=True).exists()
