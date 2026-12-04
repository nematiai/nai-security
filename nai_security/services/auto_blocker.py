import ipaddress
import logging
from datetime import timedelta

from django.core.cache import cache
from django.db.models import Count, Q
from django.utils import timezone

from ..models import (
    BlockedCountry,
    BlockedIP,
    SecurityLog,
    SecuritySettings,
    WhitelistedIP,
)

logger = logging.getLogger(__name__)


def _never_block(ip_address: str) -> bool:
    # A misconfigured proxy resolves every client to loopback; blocking it blocks everyone.
    try:
        address = ipaddress.ip_address(ip_address)
    except ValueError:
        return True
    return address.is_loopback or address.is_unspecified


class AutoBlocker:
    """Service for automatically blocking IPs and countries based on attack patterns."""

    @classmethod
    def block_ip(cls, ip_address: str, reason: str, event_count: int = 1) -> bool:
        """Block ip_address for auto_block_ip_duration_hours. False when it is loopback,
        whitelisted or already under an unexpired block."""
        if _never_block(ip_address) or WhitelistedIP.is_whitelisted(ip_address):
            return False
        now = timezone.now()
        live = Q(expires_at__isnull=True) | Q(expires_at__gt=now)
        if BlockedIP.objects.filter(live, ip_address=ip_address, is_active=True).exists():
            return False
        hours = SecuritySettings.get_settings().auto_block_ip_duration_hours
        # ip_address is unique: an expired or deactivated row is revived, not re-created.
        BlockedIP.objects.update_or_create(
            ip_address=ip_address,
            defaults={
                'reason': reason,
                'is_active': True,
                'is_auto_blocked': True,
                'block_count': event_count,
                'expires_at': now + timedelta(hours=hours) if hours > 0 else None,
            },
        )
        SecurityLog.log_event(
            ip_address=ip_address, action='AUTO_BLOCK_IP', path='system', details=reason, severity='high'
        )
        logger.warning("AUTO_BLOCK_IP: %s - %s", ip_address, reason)
        return True

    @classmethod
    def check_and_block_ip(cls, ip_address: str) -> bool:
        """Block ip_address once its security events in the window reach the threshold."""
        settings = SecuritySettings.get_settings()
        if not settings.auto_block_ip_threshold:
            return False
        window_start = timezone.now() - timedelta(hours=settings.auto_block_ip_window_hours)
        event_count = SecurityLog.objects.filter(ip_address=ip_address, created_at__gte=window_start).count()
        if event_count < settings.auto_block_ip_threshold:
            return False
        reason = f"Auto-blocked: {event_count} security events in {settings.auto_block_ip_window_hours}h"
        return cls.block_ip(ip_address, reason, event_count)

    @classmethod
    def check_and_flag_country(cls, country_code: str) -> bool:
        """
        Check if country should be flagged for review based on attack volume.
        Returns True if country was flagged/blocked.
        """
        settings = SecuritySettings.get_settings()

        if not settings.auto_block_country_threshold or not country_code:
            return False

        if BlockedCountry.objects.filter(code=country_code, is_active=True).exists():
            return False

        window_start = timezone.now() - timedelta(hours=settings.auto_block_country_window_hours)
        event_count = SecurityLog.objects.filter(country_code=country_code, created_at__gte=window_start).count()

        if event_count >= settings.auto_block_country_threshold:
            if settings.auto_block_country_enabled:
                # code is unique and the guard above only sees active rows, so a
                # country already flagged for review must be revived, not created.
                BlockedCountry.objects.update_or_create(
                    code=country_code,
                    defaults={
                        'reason': f"Auto-blocked: {event_count} attacks in {settings.auto_block_country_window_hours}h",
                        'is_active': True,
                        'is_auto_blocked': True,
                        'attack_count': event_count,
                    },
                )

                SecurityLog.log_event(
                    ip_address='0.0.0.0',  # noqa: S104
                    action='AUTO_BLOCK_COUNTRY',
                    path='system',
                    country_code=country_code,
                    details=f"Auto-blocked after {event_count} attacks",
                    severity='critical',
                )

                logger.warning(f"AUTO_BLOCK_COUNTRY: {country_code} after {event_count} attacks")
            else:
                # Just update attack count for review
                country, created = BlockedCountry.objects.get_or_create(
                    code=country_code, defaults={'is_active': False, 'attack_count': event_count}
                )
                if not created:
                    country.attack_count = event_count
                    country.save(update_fields=['attack_count', 'updated_at'])

                logger.info(f"Country {country_code} flagged for review: {event_count} attacks")

            return True

        return False

    @classmethod
    def process_recent_events(cls) -> dict:
        """
        Process recent security events and auto-block as needed.
        Called by Celery task.
        Returns summary of actions taken.
        """
        settings = SecuritySettings.get_settings()
        window_start = timezone.now() - timedelta(
            hours=max(settings.auto_block_ip_window_hours, settings.auto_block_country_window_hours)
        )

        # Get IPs with high event counts
        ip_counts = (
            SecurityLog.objects.filter(created_at__gte=window_start)
            .values('ip_address')
            .annotate(count=Count('id'))
            .filter(count__gte=settings.auto_block_ip_threshold)
        )

        blocked_ips = 0
        for item in ip_counts:
            if cls.check_and_block_ip(item['ip_address']):
                blocked_ips += 1

        # Get countries with high event counts
        country_counts = (
            SecurityLog.objects.filter(created_at__gte=window_start)
            .exclude(country_code='')
            .values('country_code')
            .annotate(count=Count('id'))
            .filter(count__gte=settings.auto_block_country_threshold)
        )

        flagged_countries = 0
        for item in country_counts:
            if cls.check_and_flag_country(item['country_code']):
                flagged_countries += 1

        return {
            'blocked_ips': blocked_ips,
            'flagged_countries': flagged_countries,
        }

    @classmethod
    def cleanup_expired_blocks(cls) -> int:
        """Remove expired IP blocks. Returns count of removed blocks."""
        expired = BlockedIP.objects.filter(expires_at__lt=timezone.now(), is_active=True)
        ips = list(expired.values_list('ip_address', flat=True))
        count = len(ips)

        if count > 0:
            expired.update(is_active=False)
            # .update() bypasses BlockedIP.save(), so without this the middleware
            # keeps 403-ing a released address for the rest of its 5-minute cache.
            cache.delete_many([f"sec_blocked_ip:{ip}" for ip in ips])
            logger.info(f"Cleaned up {count} expired IP blocks")

        return count
