from django.contrib import admin

from ..models import SecuritySettings
from .base import ModelAdmin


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

    fieldsets = (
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
                )
            },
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

    def has_add_permission(self, request):
        return not SecuritySettings.objects.exists()

    def has_delete_permission(self, request, obj=None):
        return False
