from django.db import models
from django.db.models.signals import post_delete
from django.dispatch import receiver

from ..cache import cache, rule_cache_seconds

ALLOWED_COUNTRY_CACHE_KEY = "sec_allowed_countries"


class AllowedCountry(models.Model):
    """
    Countries allowed to access the application (whitelist mode).
    Consulted only while SecuritySettings.country_whitelist_mode is on; the list
    is then exhaustive, and an empty one allows nobody.
    """

    # fmt: off
    COUNTRY_CHOICES = [
        ('AF', 'Afghanistan'), ('AL', 'Albania'), ('DZ', 'Algeria'), ('AO', 'Angola'),
        ('AR', 'Argentina'), ('AM', 'Armenia'), ('AU', 'Australia'), ('AT', 'Austria'),
        ('AZ', 'Azerbaijan'), ('BH', 'Bahrain'), ('BD', 'Bangladesh'), ('BY', 'Belarus'),
        ('BE', 'Belgium'), ('BR', 'Brazil'), ('BG', 'Bulgaria'), ('KH', 'Cambodia'),
        ('CA', 'Canada'), ('CN', 'China'), ('CO', 'Colombia'), ('HR', 'Croatia'),
        ('CU', 'Cuba'), ('CY', 'Cyprus'), ('CZ', 'Czech Republic'), ('DK', 'Denmark'),
        ('EG', 'Egypt'), ('EE', 'Estonia'), ('ET', 'Ethiopia'), ('FI', 'Finland'),
        ('FR', 'France'), ('GE', 'Georgia'), ('DE', 'Germany'), ('GH', 'Ghana'),
        ('GR', 'Greece'), ('HK', 'Hong Kong'), ('HU', 'Hungary'), ('IN', 'India'),
        ('ID', 'Indonesia'), ('IR', 'Iran'), ('IQ', 'Iraq'), ('IE', 'Ireland'),
        ('IL', 'Israel'), ('IT', 'Italy'), ('JP', 'Japan'), ('JO', 'Jordan'),
        ('KZ', 'Kazakhstan'), ('KE', 'Kenya'), ('KP', 'North Korea'), ('KR', 'South Korea'),
        ('KW', 'Kuwait'), ('LV', 'Latvia'), ('LB', 'Lebanon'), ('LY', 'Libya'),
        ('LT', 'Lithuania'), ('MY', 'Malaysia'), ('MX', 'Mexico'), ('MA', 'Morocco'),
        ('MM', 'Myanmar'), ('NL', 'Netherlands'), ('NZ', 'New Zealand'), ('NG', 'Nigeria'),
        ('NO', 'Norway'), ('OM', 'Oman'), ('PK', 'Pakistan'), ('PS', 'Palestine'),
        ('PH', 'Philippines'), ('PL', 'Poland'), ('PT', 'Portugal'), ('QA', 'Qatar'),
        ('RO', 'Romania'), ('RU', 'Russia'), ('SA', 'Saudi Arabia'), ('RS', 'Serbia'),
        ('SG', 'Singapore'), ('SK', 'Slovakia'), ('SI', 'Slovenia'), ('ZA', 'South Africa'),
        ('ES', 'Spain'), ('SD', 'Sudan'), ('SE', 'Sweden'), ('CH', 'Switzerland'),
        ('SY', 'Syria'), ('TW', 'Taiwan'), ('TH', 'Thailand'), ('TN', 'Tunisia'),
        ('TR', 'Turkey'), ('UA', 'Ukraine'), ('AE', 'United Arab Emirates'),
        ('GB', 'United Kingdom'), ('US', 'United States'), ('VE', 'Venezuela'),
        ('VN', 'Vietnam'), ('YE', 'Yemen'), ('ZW', 'Zimbabwe'),
    ]
    # fmt: on

    code = models.CharField(
        max_length=2, choices=COUNTRY_CHOICES, unique=True, db_index=True, help_text="ISO 3166-1 alpha-2 country code"
    )
    name = models.CharField(max_length=100, blank=True)
    is_active = models.BooleanField(default=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "security_allowed_country"
        verbose_name = "Allowed Country"
        verbose_name_plural = "Allowed Countries"
        ordering = ['name']

    def save(self, *args, **kwargs):
        if not self.name:
            self.name = dict(self.COUNTRY_CHOICES).get(self.code, self.code)
        super().save(*args, **kwargs)
        cache.delete(ALLOWED_COUNTRY_CACHE_KEY)

    def __str__(self):
        return f"{self.name} ({self.code})"

    @classmethod
    def active_codes(cls) -> list[str]:
        """The whole allowed set under one cache key.

        Caching per country meant adding the first row invalidated only that row:
        every country seen in the previous 5 minutes kept its cached "allowed".
        """
        codes = cache.get(ALLOWED_COUNTRY_CACHE_KEY)
        if codes is None:
            codes = list(cls.objects.filter(is_active=True).values_list('code', flat=True))
            cache.set(ALLOWED_COUNTRY_CACHE_KEY, codes, rule_cache_seconds())
        return codes

    @classmethod
    def is_whitelist_mode(cls) -> bool:
        """True when at least one country is allowed. Not the enforcement switch —
        SecuritySettings.country_whitelist_mode is."""
        return bool(cls.active_codes())

    @classmethod
    def is_country_allowed(cls, country_code: str) -> bool:
        """Check if country is allowed (only matters in whitelist mode).

        Fail CLOSED on an empty list: an operator who ticks allowlist mode with no
        rows — or deletes the last one — asked for a lockdown, not an open door.
        """
        codes = cls.active_codes()
        if not codes:
            return False
        return country_code in codes


@receiver(post_delete, sender=AllowedCountry)
def _forget_allowed_country(sender, instance, **kwargs):
    cache.delete(ALLOWED_COUNTRY_CACHE_KEY)
