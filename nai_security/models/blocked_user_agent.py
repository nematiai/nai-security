import re
from functools import cached_property

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models.signals import post_delete
from django.dispatch import receiver

from ..cache import cache, rule_cache_seconds

UA_PATTERN_CACHE_KEY = "sec_ua_patterns"
_QUANTIFIERS = ('*', '+', '?', '{')


def has_nested_quantifier(pattern: str) -> bool:
    """A quantified group that itself contains a quantifier — the (a+)+ family."""
    group_risk: list[bool] = []
    in_class = False
    i = 0
    while i < len(pattern):
        c = pattern[i]
        nxt = pattern[i + 1 : i + 2]
        if c == '\\':
            i += 2
            continue
        if in_class:
            in_class = c != ']'
        elif c == '[':
            in_class = True
        elif c == '(':
            group_risk.append(False)
            if nxt == '?':
                i += 1
        elif c == ')' and group_risk:
            risky = group_risk.pop()
            if risky and nxt in _QUANTIFIERS:
                return True
            if group_risk and risky:
                group_risk[-1] = True
        elif c in _QUANTIFIERS and group_risk:
            group_risk[-1] = True
        i += 1
    return False


class BlockedUserAgent(models.Model):
    """
    Blocked user agents (bots, scrapers, etc.).
    Supports exact match or regex pattern.
    """

    BLOCK_TYPE_CHOICES = [
        ('exact', 'Exact Match'),
        ('contains', 'Contains'),
        ('regex', 'Regex Pattern'),
    ]

    CATEGORY_CHOICES = [
        ('bot', 'Bad Bot'),
        ('scraper', 'Scraper'),
        ('spam', 'Spam Bot'),
        ('attack', 'Attack Tool'),
        ('ai_training', 'AI Training Crawler'),
        ('ai_search', 'AI Search Crawler'),
        ('ai_assistant', 'AI Assistant / Agent'),
        ('custom', 'Custom'),
    ]

    pattern = models.CharField(max_length=500, unique=True, db_index=True, help_text="User agent pattern to block")
    block_type = models.CharField(max_length=20, choices=BLOCK_TYPE_CHOICES, default='contains')
    category = models.CharField(max_length=20, choices=CATEGORY_CHOICES, default='bot')
    description = models.CharField(max_length=255, blank=True)
    is_active = models.BooleanField(default=True, db_index=True)
    is_auto_synced = models.BooleanField(default=False, help_text="Automatically synced from public list")
    block_count = models.PositiveIntegerField(default=0, help_text="Times this pattern blocked")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "security_blocked_user_agent"
        verbose_name = "Blocked User Agent"
        verbose_name_plural = "Blocked User Agents"
        ordering = ['-block_count', 'pattern']

    def clean(self):
        if self.block_type == 'regex' and has_nested_quantifier(self.pattern or ''):
            raise ValidationError(
                {
                    'pattern': (
                        "Nested quantifier (e.g. '(a+)+') backtracks exponentially and can "
                        "hang a worker on a crafted User-Agent. Rewrite it without one."
                    )
                }
            )

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        cache.delete(UA_PATTERN_CACHE_KEY)

    def __str__(self):
        return f"{self.pattern[:50]} ({self.get_category_display()})"

    @cached_property
    def pattern_lower(self) -> str:
        return self.pattern.lower()

    def matches(self, user_agent: str, ua_lower: str | None = None) -> bool:
        """Check if user agent matches this pattern."""
        if not user_agent:
            return False
        if ua_lower is None:
            ua_lower = user_agent.lower()
        if self.block_type == 'exact':
            return ua_lower == self.pattern_lower
        elif self.block_type == 'contains':
            return self.pattern_lower in ua_lower
        elif self.block_type == 'regex':
            try:
                ua = user_agent[: int(settings.NAI_SECURITY_UA_REGEX_MAX_LENGTH)]
                return bool(re.search(self.pattern, ua, re.IGNORECASE))
            except re.error:
                return False
        return False

    @classmethod
    def is_user_agent_blocked(cls, user_agent: str) -> tuple[bool, 'BlockedUserAgent | None']:
        """Check if user agent is blocked. Returns (is_blocked, matched_pattern)."""
        if not user_agent:
            return False, None

        patterns = cache.get(UA_PATTERN_CACHE_KEY)
        if patterns is None:
            patterns = list(cls.objects.filter(is_active=True))
            cache.set(UA_PATTERN_CACHE_KEY, patterns, rule_cache_seconds())

        ua_lower = user_agent.lower()
        for pattern in patterns:
            if pattern.matches(user_agent, ua_lower):
                return True, pattern
        return False, None


@receiver(post_delete, sender=BlockedUserAgent)
def _forget_blocked_user_agent(sender, instance, **kwargs):
    cache.delete(UA_PATTERN_CACHE_KEY)
