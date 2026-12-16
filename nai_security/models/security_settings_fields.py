from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models

from .security_settings_agentic import SecuritySettingsAgentic
from .security_settings_cloudflare import SecuritySettingsCloudflare
from .security_settings_ext import SecuritySettingsV24
from .security_settings_response import SecuritySettingsResponse
from .security_settings_signup import SecuritySettingsSignup
from .security_settings_v42 import SecuritySettingsV42


class SecuritySettingsFields(
    SecuritySettingsAgentic,
    SecuritySettingsCloudflare,
    SecuritySettingsResponse,
    SecuritySettingsSignup,
    SecuritySettingsV24,
    SecuritySettingsV42,
):
    """All SecuritySettings columns, in the order the table always had: the mixins' first, then these."""

    auto_block_ip_threshold = models.PositiveIntegerField(
        default=10, help_text="Block IP after this many security events in the time window"
    )
    auto_block_ip_window_hours = models.PositiveIntegerField(
        default=1, help_text="Time window (hours) for IP auto-block threshold"
    )
    auto_block_ip_duration_hours = models.PositiveIntegerField(
        default=24, help_text="How long to auto-block an IP (hours). 0 = permanent"
    )
    auto_block_path_probe = models.BooleanField(
        default=False,
        help_text="Block an IP on its first request to a leak path (/.env, /.git, *.php, ...), for the "
        "auto-block duration. Needs path blocking. Off by default: one probe blocks everyone behind a shared IP",
    )
    auto_block_spray_usernames = models.PositiveIntegerField(
        default=0,
        help_text="Block an IP that fails logins for this many different usernames within the spray window. "
        "0 = off. Counted in the Django cache: use a shared cache (Redis) when running several workers",
    )
    auto_block_spray_window_minutes = models.PositiveIntegerField(
        default=10,
        validators=[MinValueValidator(1), MaxValueValidator(1440)],
        help_text="Time window (minutes) for the username spray count",
    )

    max_login_attempts = models.PositiveIntegerField(
        default=5,
        validators=[MinValueValidator(1), MaxValueValidator(100)],
        help_text="Maximum failed login attempts before account lockout (1-100)",
    )
    axes_cooloff_minutes = models.PositiveIntegerField(
        default=0,
        validators=[MaxValueValidator(1440)],
        help_text="Minutes before locked account auto-unlocks (0 = permanent lock until manual reset)",
    )
    axes_attempt_expiry_enabled = models.BooleanField(
        default=False, help_text="Each failed attempt expires independently (requires cooloff > 0)"
    )

    auto_block_country_threshold = models.PositiveIntegerField(
        default=100, help_text="Consider auto-blocking country after this many attacks"
    )
    auto_block_country_window_hours = models.PositiveIntegerField(
        default=24, help_text="Time window (hours) for country auto-block threshold"
    )
    auto_block_country_enabled = models.BooleanField(
        default=False, help_text="Auto-block countries (requires manual review)"
    )

    alert_on_new_country = models.BooleanField(default=True, help_text="Flag login as suspicious when from new country")
    alert_on_new_ip = models.BooleanField(default=False, help_text="Flag login as suspicious when from new IP")
    max_countries_per_day = models.PositiveIntegerField(
        default=3, help_text="Flag as suspicious if user logs in from more countries in a day"
    )

    sync_disposable_domains = models.BooleanField(default=True, help_text="Auto-sync disposable email domain list")
    sync_bad_bots = models.BooleanField(default=True, help_text="Auto-sync bad bot user agent list")
    last_sync_at = models.DateTimeField(null=True, blank=True)

    log_retention_days = models.PositiveIntegerField(
        default=90, help_text="Delete security log rows older than this many days (0 = keep forever)"
    )

    notify_on_auto_block = models.BooleanField(
        default=True, help_text="Send notification when IP/country is auto-blocked"
    )
    notification_email = models.EmailField(blank=True, help_text="Email for security notifications")
    telegram_notifications = models.BooleanField(default=False, help_text="Send Telegram notifications")

    country_blocking_enabled = models.BooleanField(default=True)
    country_whitelist_mode = models.BooleanField(
        default=False, help_text="If enabled, only allowed countries can access"
    )
    ip_blocking_enabled = models.BooleanField(default=True)
    email_blocking_enabled = models.BooleanField(default=True)
    domain_blocking_enabled = models.BooleanField(default=True)
    user_agent_blocking_enabled = models.BooleanField(default=True)
    path_blocking_enabled = models.BooleanField(
        default=True,
        help_text="Block requests to /.git, /.env, server-status, and similar leak paths",
    )
    login_history_enabled = models.BooleanField(default=True)
    signature_detection_enabled = models.BooleanField(
        default=True,
        help_text="Match requests against the injection signature set (SQLi, NoSQL, SSTI, ...)",
    )
    signature_blocking_enabled = models.BooleanField(
        default=False,
        help_text="Return 403 on a signature match. Off = log only, which is the safe default "
        "until you have seen what your own traffic matches",
    )
    passive_scan_enabled = models.BooleanField(
        default=True,
        help_text="Inspect our own responses for internal IPs, database errors, stack traces "
        "and missing security headers (requires PassiveScanMiddleware)",
    )

    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        abstract = True
