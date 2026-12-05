from django.db import models
from django.db.models.signals import post_delete
from django.dispatch import receiver
from django.utils import timezone

from ..cache import cache


class BlockedIP(models.Model):
    """Manually or automatically blocked IP addresses."""

    ip_address = models.GenericIPAddressField(
        unique=True, db_index=True, help_text="IP address to block (IPv4 or IPv6)"
    )
    reason = models.TextField(blank=True, help_text="Reason for blocking")
    is_active = models.BooleanField(default=True, db_index=True)
    is_auto_blocked = models.BooleanField(default=False, help_text="Automatically blocked due to suspicious activity")
    block_count = models.PositiveIntegerField(default=0, help_text="Number of times this IP triggered security rules")
    expires_at = models.DateTimeField(null=True, blank=True, db_index=True, help_text="Leave empty for permanent block")
    offense_count = models.PositiveIntegerField(default=0, help_text="Auto-blocks so far, drives escalation")
    edge_rule_id = models.CharField(max_length=64, blank=True, help_text="Cloudflare IP Access Rule id")
    country_code = models.CharField(max_length=2, blank=True, help_text="Detected country")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "security_blocked_ip"
        verbose_name = "Blocked IP"
        verbose_name_plural = "Blocked IPs"
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['ip_address', 'is_active']),
            models.Index(fields=['-created_at']),
        ]

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        cache.delete(f"sec_blocked_ip:{self.ip_address}")

    def is_expired(self):
        if self.expires_at is None:
            return False
        return timezone.now() > self.expires_at

    def __str__(self):
        status = ""
        if self.is_expired():
            status = " [EXPIRED]"
        elif self.is_auto_blocked:
            status = " [AUTO]"
        return f"{self.ip_address}{status}"


@receiver(post_delete, sender=BlockedIP)
def _forget_blocked_ip(sender, instance, **kwargs):
    """Also runs for queryset and admin bulk deletes, which skip Model.delete()."""
    from ..edge import forget_rule

    cache.delete(f"sec_blocked_ip:{instance.ip_address}")
    forget_rule(instance.edge_rule_id)
