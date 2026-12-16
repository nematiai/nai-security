import logging

from django.conf import settings as django_settings
from django.core.exceptions import ValidationError

from ..cache import cache
from .security_settings_fields import SecuritySettingsFields

logger = logging.getLogger(__name__)


class SecuritySettings(SecuritySettingsFields):
    """
    Global security settings (singleton model).
    Configurable thresholds for automation.
    """

    class Meta:
        db_table = "security_settings"
        verbose_name = "Security Settings"
        verbose_name_plural = "Security Settings"

    def __str__(self):
        return "Security Settings"

    def clean(self):
        super().clean()
        errors = {}
        if self.axes_attempt_expiry_enabled and self.axes_cooloff_minutes == 0:
            errors['axes_attempt_expiry_enabled'] = "Attempt expiry requires cooloff time > 0 minutes."
        if self.risk_lock_score < self.risk_alert_score:
            errors['risk_lock_score'] = "The lock score cannot be below the alert score."
        if self.block_hosting_pages and not self.verify_crawlers:
            errors['block_hosting_pages'] = (
                "Turn on verify_crawlers first: without the published ranges, search engines that crawl from "
                "cloud networks (Bingbot from Azure) are held too."
            )
        if errors:
            raise ValidationError(errors)

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)
        cache.delete('security_settings')
        from ..networks import bump_index
        from ..services.crawler_feeds import apply_ai_policy

        bump_index('blocked')
        apply_ai_policy(self)
        try:
            from nai_security.handlers.axes_integration import refresh_axes_from_db

            refresh_axes_from_db()
        except ImportError:
            pass

    @classmethod
    def get_settings(cls) -> 'SecuritySettings':
        """Read the singleton settings instance (cached).

        Read-only: this runs on every request, and a get_or_create here made the
        hot path a WRITE — fatal on a read replica and pointless work on a cache
        miss. An absent row yields the same defaults a freshly created one would;
        the admin creates it on first save. A cache outage falls through to the
        database: raising here crashed every request and `check --deploy`
        wherever the cache host was unreachable.
        """
        try:
            cached = cache.get('security_settings')
        except Exception:
            logger.warning("security_settings cache read failed; reading the database", exc_info=True)
            cached = None
        if cached:
            return cached

        settings = cls.objects.filter(pk=1).first() or cls(pk=1)
        try:
            ttl = int(django_settings.NAI_SECURITY_SETTINGS_CACHE_SECONDS)
            cache.set('security_settings', settings, ttl)
        except Exception:
            logger.warning("security_settings cache write failed", exc_info=True)
        return settings

    @classmethod
    def load(cls):
        """Alias for get_settings()."""
        return cls.get_settings()
