import logging
from datetime import timedelta

from django.utils import timezone

from ..alerts import send_alert
from ..models import BlockedCountry, SecurityLog, SecuritySettings
from .block_policy import _offences

# AutoBlocker's logger name, kept so LOGGING config keyed on it still sees these lines.
logger = logging.getLogger('nai_security.services.auto_blocker')


def check_and_flag_country(country_code: str) -> bool:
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
    event_count = _offences().filter(country_code=country_code, created_at__gte=window_start).count()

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
            send_alert(f"Auto-blocked country {country_code}", f"{event_count} attacks in the window.")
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
