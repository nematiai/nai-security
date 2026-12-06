import logging
from typing import NamedTuple

from django.db import models
from django.db.models.signals import post_delete
from django.dispatch import receiver

from ..cache import cache, rule_cache_seconds
from ..paths import _normalize

logger = logging.getLogger(__name__)

RATE_LIMIT_RULE_CACHE_KEY = "sec_rate_limit_rules:v2"

_PERIOD_SECONDS = {'s': 1, 'm': 60, 'h': 3600, 'd': 86400}


class Rule(NamedTuple):
    pk: int
    prefix: str
    method: str
    limit: int
    period: int
    key_by: str
    key_header: str
    sliding: bool


class RateLimitRule(models.Model):
    """Path-prefix rate limits, enforced by RateLimitLoggingMiddleware.

    Applies before the view runs; django-ratelimit's per-view decorators are
    unaffected and a request denied here never reaches them.
    """

    RATE_CHOICES = [
        ('1/m', '1 per minute'),
        ('5/m', '5 per minute'),
        ('10/m', '10 per minute'),
        ('30/m', '30 per minute'),
        ('60/m', '60 per minute'),
        ('100/m', '100 per minute'),
        ('5/h', '5 per hour'),
        ('10/h', '10 per hour'),
        ('50/h', '50 per hour'),
        ('100/h', '100 per hour'),
        ('500/h', '500 per hour'),
        ('1000/h', '1000 per hour'),
        ('1000/d', '1000 per day'),
        ('5000/d', '5000 per day'),
    ]

    METHOD_CHOICES = [
        ('ALL', 'All Methods'),
        ('GET', 'GET'),
        ('POST', 'POST'),
        ('PUT', 'PUT'),
        ('PATCH', 'PATCH'),
        ('DELETE', 'DELETE'),
    ]

    name = models.CharField(max_length=100, help_text="Rule name for identification")
    path_pattern = models.CharField(
        max_length=255, db_index=True, help_text="URL path pattern (e.g., /api/v1/auth/, /api/v1/chat/)"
    )
    rate = models.CharField(max_length=20, choices=RATE_CHOICES, default='100/m')
    method = models.CharField(max_length=10, choices=METHOD_CHOICES, default='ALL')
    KEY_CHOICES = [
        ('ip', 'Client IP (IPv6 grouped by prefix)'),
        ('user', 'Signed-in user, else client IP'),
        ('header', 'Request header value (API key), else client IP'),
    ]
    key_by = models.CharField(max_length=10, choices=KEY_CHOICES, default='ip')
    key_header = models.CharField(
        max_length=100, blank=True, help_text="Header counted when keyed by header, e.g. X-API-Key"
    )
    sliding_window = models.BooleanField(
        default=False,
        help_text="Weigh the previous window in, so a burst across a window boundary cannot reach 2x the limit",
    )
    is_active = models.BooleanField(default=True, db_index=True)
    block_count = models.PositiveIntegerField(default=0, help_text="Times this rule triggered")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "security_rate_limit_rule"
        verbose_name = "Rate Limit Rule"
        verbose_name_plural = "Rate Limit Rules"
        ordering = ['path_pattern']
        unique_together = ['path_pattern', 'method']

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        cache.delete(RATE_LIMIT_RULE_CACHE_KEY)

    def __str__(self):
        return f"{self.name}: {self.path_pattern} ({self.rate})"

    @classmethod
    def active_rules(cls) -> list[Rule]:
        """Enforceable rules, longest prefix first so the most specific rule wins. One cache key."""
        rules = cache.get(RATE_LIMIT_RULE_CACHE_KEY)
        if rules is None:
            fields = ('pk', 'path_pattern', 'method', 'rate', 'key_by', 'key_header', 'sliding_window')
            rows = cls.objects.filter(is_active=True).values_list(*fields)
            rules = sorted(
                (r for r in (cls._compile(*row) for row in rows) if r),
                key=lambda rule: len(rule[1]),
                reverse=True,
            )
            cache.set(RATE_LIMIT_RULE_CACHE_KEY, rules, rule_cache_seconds())
        return rules

    @staticmethod
    def _compile(pk, path_pattern, method, rate, key_by='ip', key_header='', sliding=False):
        limit, _, period = rate.partition('/')
        seconds = _PERIOD_SECONDS.get(period)
        if not seconds or not limit.isdigit() or not path_pattern.strip():
            logger.warning("RATE_LIMIT_RULE_IGNORED: rule %s has rate %r", pk, rate)
            return None
        return Rule(pk, _normalize(path_pattern), method, int(limit), seconds, key_by, key_header.strip(), sliding)


@receiver(post_delete, sender=RateLimitRule)
def _forget_rate_limit_rule(sender, instance, **kwargs):
    cache.delete(RATE_LIMIT_RULE_CACHE_KEY)
