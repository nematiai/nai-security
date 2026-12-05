import ipaddress

from django.core.exceptions import ValidationError
from django.db import models
from django.db.models.signals import post_delete
from django.dispatch import receiver
from django.utils import timezone

from ..networks import bump_index


class BlockedNetwork(models.Model):
    """A blocked CIDR range: entered by hand, an auto-blocked IPv6 prefix, or a synced feed."""

    SOURCE_CHOICES = [
        ('manual', 'Manual'),
        ('auto', 'Auto-blocked'),
        ('spamhaus', 'Spamhaus DROP'),
        ('tor', 'Tor exit list'),
    ]

    cidr = models.CharField(max_length=49, unique=True, help_text="e.g. 203.0.113.0/24 or 2001:db8::/48")
    source = models.CharField(max_length=10, choices=SOURCE_CHOICES, default='manual', db_index=True)
    reason = models.TextField(blank=True)
    is_active = models.BooleanField(default=True, db_index=True)
    is_auto_blocked = models.BooleanField(default=False)
    block_count = models.PositiveIntegerField(default=0)
    offense_count = models.PositiveIntegerField(default=0, help_text="Auto-blocks so far, drives escalation")
    expires_at = models.DateTimeField(null=True, blank=True, db_index=True, help_text="Empty = permanent")
    edge_rule_id = models.CharField(max_length=64, blank=True, help_text="Cloudflare IP Access Rule id")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "security_blocked_network"
        verbose_name = "Blocked Network"
        verbose_name_plural = "Blocked Networks"
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.cidr} ({self.get_source_display()})"

    def clean(self):
        try:
            network = ipaddress.ip_network(self.cidr.strip(), strict=False)
        except ValueError as exc:
            raise ValidationError({'cidr': str(exc)}) from exc
        if network.prefixlen < (8 if network.version == 4 else 16):
            raise ValidationError({'cidr': "Too broad: at most a /8 (IPv4) or /16 (IPv6)."})
        self.cidr = str(network)

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        bump_index('blocked')

    def is_expired(self):
        return self.expires_at is not None and timezone.now() > self.expires_at


class CrawlerRange(models.Model):
    """A published IP range of a verified crawler, refreshed by sync_security_lists."""

    crawler = models.CharField(max_length=40, db_index=True)
    cidr = models.CharField(max_length=49)

    class Meta:
        db_table = "security_crawler_range"
        unique_together = ['crawler', 'cidr']

    def __str__(self):
        return f"{self.crawler} {self.cidr}"


@receiver(post_delete, sender=BlockedNetwork)
def _forget_blocked_network(sender, instance, **kwargs):
    """Also runs for queryset and admin bulk deletes, which skip Model.delete()."""
    from ..edge import forget_rule

    bump_index('blocked')
    forget_rule(instance.edge_rule_id)
