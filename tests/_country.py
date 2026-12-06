from django.core.cache import cache

from nai_security.models import SecuritySettings


def _enable_whitelist_mode():
    row = SecuritySettings.get_settings()
    row.country_whitelist_mode = True
    row.save()
    cache.clear()
