from django.db import models


class SecuritySettingsV42(models.Model):
    """Settings added in 4.2.0. Every new rule starts off, so an upgrade changes no traffic."""

    signature_exempt_paths = models.TextField(
        blank=True,
        help_text="Path prefixes, one per line, the injection signatures never scan: endpoints that take attack "
        "text on purpose, such as security-test inputs or a code editor's save",
    )

    scraper_exempt_paths = models.TextField(
        blank=True,
        help_text="Path prefixes, one per line, that servers and apps call: API, webhooks, mobile app, e.g. /api/ "
        "and /_allauth/. The scraper rules below skip them. List these before turning a rule on",
    )
    block_scraper_tools = models.BooleanField(
        default=False,
        help_text="Refuse pages to HTTP libraries, command-line tools, headless browsers and site copiers "
        "(python-requests, curl, Go, HeadlessChrome, HTTrack...) and to requests with no user agent",
    )
    block_hosting_pages = models.BooleanField(
        default=False,
        help_text="Hold page requests from cloud-hosting networks (AWS, Google Cloud, Azure, Hetzner...). Search "
        "engines inside their published ranges, link previews and uptime monitors pass; a signed-in user is never "
        "held. A Turnstile challenge when its keys are set, so a person on a VPN gets through; else a 403. "
        "Needs verify_crawlers and GeoLite2-ASN",
    )
    page_views_per_minute = models.PositiveIntegerField(
        default=0,
        help_text="Hold an address that loads more pages than this in one minute: a Turnstile challenge when its "
        "keys are set, else a 429. Verified search engines are not counted. 0 = off",
    )

    class Meta:
        abstract = True
