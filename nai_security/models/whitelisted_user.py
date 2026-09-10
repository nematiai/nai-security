from django.core.cache import cache
from django.db import models
from django.conf import settings


class WhitelistedUser(models.Model):
    """Users exempted from security checks."""

    EXEMPTION_CHOICES = [
        ('rate_limit', 'Rate Limiting Only'),
        ('ip_block', 'IP Blocking Only'),
        ('geo_block', 'Country/Geo Blocking Only'),
        ('lockout', 'Login Lockout Only'),
        ('all', 'All Security Checks'),
    ]

    LOCKOUT = 'lockout'

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='security_whitelist',
        help_text="User to exempt from security checks"
    )
    exemption_type = models.CharField(
        max_length=20,
        choices=EXEMPTION_CHOICES,
        default='all',
        help_text="Type of security check to bypass"
    )
    reason = models.TextField(
        blank=True,
        help_text="Reason for whitelisting this user"
    )
    is_active = models.BooleanField(
        default=True,
        help_text="Whether this whitelist entry is active"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='whitelists_created'
    )
    expires_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text="Optional expiration date for temporary exemptions"
    )

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        cache.delete(f"sec_user_exempt:{self.user_id}")
        if self.is_active:
            self._reset_axes_lockout()

    def delete(self, *args, **kwargs):
        user_id = self.user_id
        super().delete(*args, **kwargs)
        cache.delete(f"sec_user_exempt:{user_id}")

    def covers_lockout(self) -> bool:
        """True only for exemption types that grant a login-lockout bypass."""
        return self.exemption_type in (self.LOCKOUT, 'all')

    def _reset_axes_lockout(self):
        """
        Clear any active axes lockout for this user. Called on save() when the
        whitelist is active so adding a user immediately unlocks them — not just
        permits future logins. Only a lockout-covering exemption_type qualifies;
        a rate_limit/ip_block/geo_block row must never clear a lockout.
        """
        if not self.covers_lockout():
            return
        try:
            from axes.utils import reset
        except ImportError:
            return
        try:
            username = self.user.get_username()
            if username:
                reset(username=username)
        except Exception:
            pass

    class Meta:
        db_table = 'security_whitelisted_user'
        verbose_name = 'Whitelisted User'
        verbose_name_plural = 'Whitelisted Users'

    def __str__(self):
        return f"{self.user} ({self.get_exemption_type_display()})"

    @classmethod
    def is_whitelisted(cls, user, check_type='all'):
        """Check if user is whitelisted for specific security check."""
        if not user or not user.is_authenticated:
            return False

        from django.utils import timezone
        now = timezone.now()

        try:
            whitelist = cls.objects.get(
                user=user,
                is_active=True,
                exemption_type__in=[check_type, 'all']
            )
            if whitelist.expires_at and whitelist.expires_at < now:
                return False
            return True
        except cls.DoesNotExist:
            return False