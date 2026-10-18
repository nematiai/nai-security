import logging

from django.core.cache import cache
from django.db import models

from ..paths import _normalize

logger = logging.getLogger(__name__)

RATE_LIMIT_RULE_CACHE_KEY = "sec_rate_limit_rules"

_PERIOD_SECONDS = {'s': 1, 'm': 60, 'h': 3600, 'd': 86400}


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

    def delete(self, *args, **kwargs):
        super().delete(*args, **kwargs)
        cache.delete(RATE_LIMIT_RULE_CACHE_KEY)

    def __str__(self):
        return f"{self.name}: {self.path_pattern} ({self.rate})"

    @classmethod
    def active_rules(cls) -> list[tuple]:
        """Enforceable rules as (pk, prefix, method, limit, period_seconds),
        longest prefix first so the most specific rule wins. One cache key."""
        rules = cache.get(RATE_LIMIT_RULE_CACHE_KEY)
        if rules is None:
            rows = cls.objects.filter(is_active=True).values_list('pk', 'path_pattern', 'method', 'rate')
            rules = sorted(
                (r for r in (cls._compile(*row) for row in rows) if r),
                key=lambda rule: len(rule[1]),
                reverse=True,
            )
            cache.set(RATE_LIMIT_RULE_CACHE_KEY, rules, 300)
        return rules

    @staticmethod
    def _compile(pk, path_pattern, method, rate):
        limit, _, period = rate.partition('/')
        seconds = _PERIOD_SECONDS.get(period)
        if not seconds or not limit.isdigit() or not path_pattern.strip():
            logger.warning("RATE_LIMIT_RULE_IGNORED: rule %s has rate %r", pk, rate)
            return None
        return (pk, _normalize(path_pattern), method, int(limit), seconds)
