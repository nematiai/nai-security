from django.contrib import admin

from ..models import SecuritySettings
from .base import ModelAdmin
from .circuit_breaker import reset_circuit_breaker
from .signup_fieldsets import RESPONSE_FIELDSETS, SIGNUP_FIELDSETS


@admin.register(SecuritySettings)
class SecuritySettingsAdmin(ModelAdmin):
    list_display = [
        "__str__",
        "country_blocking_enabled",
        "ip_blocking_enabled",
        "email_blocking_enabled",
        "login_history_enabled",
        "updated_at",
    ]

    fieldsets: tuple = (
        (
            "Feature Toggles",
            {
                "fields": (
                    "country_blocking_enabled",
                    "country_whitelist_mode",
                    "ip_blocking_enabled",
                    "email_blocking_enabled",
                    "domain_blocking_enabled",
                    "user_agent_blocking_enabled",
                    "path_blocking_enabled",
                    "login_history_enabled",
                )
            },
        ),
        (
            "Injection Signatures",
            {
                "fields": ("signature_detection_enabled", "signature_blocking_enabled"),
                "description": "Blocking off = log only. Watch SecurityLog for SIGNATURE_MATCH before turning it on.",
            },
        ),
        (
            "Passive Response Scan",
            {
                "fields": ("passive_scan_enabled",),
                "description": "Needs nai_security.middleware.PassiveScanMiddleware in MIDDLEWARE.",
            },
        ),
        (
            "Axes Login Protection",
            {
                "fields": (
                    "max_login_attempts",
                    "axes_cooloff_minutes",
                    "axes_attempt_expiry_enabled",
                )
            },
        ),
        (
            "Auto-Block IP Settings",
            {
                "fields": (
                    "auto_block_ip_threshold",
                    "auto_block_ip_window_hours",
                    "auto_block_ip_duration_hours",
                    "auto_block_path_probe",
                    "auto_block_spray_usernames",
                    "auto_block_spray_window_minutes",
                    "auto_block_escalation_factor",
                    "auto_block_max_duration_hours",
                    "challenge_auto_blocks",
                    "push_blocks_to_edge",
                )
            },
        ),
        (
            "Feeds",
            {
                "fields": (
                    "sync_spamhaus_drop",
                    "sync_tor_exits",
                    "sync_ai_crawlers",
                    "block_ai_training",
                    "block_ai_search",
                    "block_ai_assistants",
                    "verify_crawlers",
                ),
                "description": "Applied by the sync_security_lists task; run it daily. Spamhaus DROP data "
                "© The Spamhaus Project; ai-robots-txt list under the MIT licence.",
            },
        ),
        (
            "Login Attacks",
            {
                "fields": (
                    "credential_stuffing_ips",
                    "credential_stuffing_window_minutes",
                    "check_pwned_passwords",
                    "flag_hosting_logins",
                    "hosting_blocked_paths",
                ),
            },
        ),
        (
            "Honeypots",
            {"fields": ("honeypot_paths", "honeypot_field_enabled", "honeypot_auto_block")},
        ),
        (
            "Auto-Block Country Settings",
            {
                "fields": (
                    "auto_block_country_enabled",
                    "auto_block_country_threshold",
                    "auto_block_country_window_hours",
                )
            },
        ),
        (
            "Login Anomaly Detection",
            {
                "fields": (
                    "alert_on_new_country",
                    "alert_on_new_ip",
                    "max_countries_per_day",
                )
            },
        ),
        (
            "Sync Settings",
            {
                "fields": ("sync_disposable_domains", "sync_bad_bots", "last_sync_at"),
            },
        ),
        (
            "Log Retention",
            {
                "fields": ("log_retention_days",),
            },
        ),
        (
            "Notifications",
            {
                "fields": ("notify_on_auto_block", "notification_email", "telegram_notifications"),
            },
        ),
    )

    fieldsets += SIGNUP_FIELDSETS + RESPONSE_FIELDSETS
    readonly_fields = ['auto_response_tripped', 'auto_response_tripped_at']
    actions = [reset_circuit_breaker]

    def has_add_permission(self, request):
        return not SecuritySettings.objects.exists()

    def has_delete_permission(self, request, obj=None):
        return False
