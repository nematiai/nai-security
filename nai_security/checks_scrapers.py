"""Deploy checks for the 4.2.0 scraper rules."""

from django.conf import settings
from django.core.checks import Tags, Warning, register

from .checks_signup import _settings_row


@register(Tags.security, deploy=True)
def check_scraper_rules(app_configs, **kwargs):
    row = _settings_row()
    if row is None:
        return []
    warnings = []
    if (
        row.block_scraper_tools or row.block_hosting_pages or row.page_views_per_minute
    ) and not row.scraper_exempt_paths.strip():
        warnings.append(
            Warning(
                "A scraper rule is on but scraper_exempt_paths is empty.",
                hint="API clients, webhooks and the mobile app are then judged as page visitors: HTTP "
                "libraries refused, cloud servers held. List their path prefixes, e.g. /api/ and /_allauth/.",
                id='nai_security.W033',
            )
        )
    if row.block_hosting_pages and not settings.NAI_SECURITY_GEOIP_ASN_PATH:
        warnings.append(
            Warning(
                "block_hosting_pages is on but NAI_SECURITY_GEOIP_ASN_PATH is empty.",
                hint="Without the GeoLite2-ASN database no address is known to be a hosting network, so the "
                "rule holds nothing. Download it with download_geoip --edition ASN.",
                id='nai_security.W034',
            )
        )
    return warnings
