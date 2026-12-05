from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models


class SecuritySettingsV24(models.Model):
    """Settings added in 2.4.0. Every new block or alert starts off, so an upgrade changes no traffic."""

    auto_block_escalation_factor = models.PositiveSmallIntegerField(
        default=1,
        validators=[MinValueValidator(1), MaxValueValidator(10)],
        help_text="Multiply a repeat offender's auto-block duration by this per offence. 1 = no escalation",
    )
    auto_block_max_duration_hours = models.PositiveIntegerField(
        default=720,
        validators=[MinValueValidator(1)],
        help_text="Cap on an escalated auto-block; the offence count resets once a block ended longer ago than this",
    )
    credential_stuffing_ips = models.PositiveIntegerField(
        default=0,
        help_text="Alert when one username fails logins from this many different IPs within the window. 0 = off",
    )
    credential_stuffing_window_minutes = models.PositiveIntegerField(
        default=60, validators=[MinValueValidator(1), MaxValueValidator(1440)]
    )
    check_pwned_passwords = models.BooleanField(
        default=False,
        help_text="On login, look the password up in Have I Been Pwned (k-anonymity; only 5 hash characters "
        "leave the server). Needs PwnedPasswordBackend first in AUTHENTICATION_BACKENDS",
    )
    flag_hosting_logins = models.BooleanField(
        default=False, help_text="Mark a login from a cloud-hosting network as suspicious (needs GeoLite2-ASN)"
    )
    hosting_blocked_paths = models.TextField(
        blank=True,
        help_text="Path prefixes, one per line, that refuse requests from cloud-hosting networks, e.g. /accounts/signup/",
    )
    honeypot_paths = models.TextField(
        blank=True, help_text="Decoy paths, one per line, e.g. /admin/ once the real admin has moved"
    )
    honeypot_field_enabled = models.BooleanField(
        default=False,
        help_text="Reject form posts that fill the hidden {% nai_honeypot_field %} input. Reads request.POST "
        "in middleware, so views that swap upload handlers must be exempt",
    )
    honeypot_auto_block = models.BooleanField(default=True, help_text="Auto-block an IP that trips a honeypot")
    sync_spamhaus_drop = models.BooleanField(
        default=False, help_text="Block the Spamhaus DROP networks, refreshed by sync_security_lists"
    )
    sync_tor_exits = models.BooleanField(default=False, help_text="Block Tor exit nodes from the Tor Project list")
    sync_ai_crawlers = models.BooleanField(default=False, help_text="Sync the ai-robots-txt crawler list (MIT)")
    block_ai_training = models.BooleanField(default=True, help_text="Block AI crawlers that collect training data")
    block_ai_search = models.BooleanField(default=False, help_text="Block AI search crawlers")
    block_ai_assistants = models.BooleanField(
        default=False, help_text="Block AI assistants and agents fetching a page because a person asked"
    )
    verify_crawlers = models.BooleanField(
        default=False,
        help_text="Block a request claiming to be Googlebot, Bingbot, GPTBot, ClaudeBot, Applebot... from "
        "outside that company's published IP ranges",
    )
    challenge_auto_blocks = models.BooleanField(
        default=False,
        help_text="Show auto-blocked visitors a Cloudflare Turnstile challenge instead of a 403 "
        "(needs NAI_SECURITY_TURNSTILE_SITE_KEY and _SECRET_KEY)",
    )
    push_blocks_to_edge = models.BooleanField(
        default=False, help_text="Mirror IP blocks to Cloudflare IP Access Rules (needs the Cloudflare settings)"
    )

    class Meta:
        abstract = True
