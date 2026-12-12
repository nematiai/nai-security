from django.contrib import admin
from django.utils.html import format_html
from django.utils.safestring import mark_safe

from ..models import LoginHistory, SecurityLog, SecurityLogSeal
from .base import ModelAdmin
from .networks import DashboardMixin


@admin.register(LoginHistory)
class LoginHistoryAdmin(ModelAdmin):
    list_display = ["created_at", "user", "ip_address", "country_code", "device_type", "suspicious_badge"]
    list_filter = ["is_suspicious", "country_code", "device_type", "created_at"]
    search_fields = ["user__email", "ip_address", "country_code"]
    readonly_fields = [
        "user",
        "ip_address",
        "country_code",
        "city",
        "user_agent",
        "device_type",
        "browser",
        "os",
        "is_suspicious",
        "suspicious_reason",
        "session_key",
        "created_at",
    ]
    ordering = ["-created_at"]

    @admin.display(description="Suspicious")
    def suspicious_badge(self, obj):
        if obj.is_suspicious:
            return format_html(
                "<span style=\"color: red;\" title=\"{}\">WARNING</span>",
                obj.suspicious_reason,
            )
        return mark_safe("<span style=\"color: green;\">OK</span>")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(SecurityLog)
class SecurityLogAdmin(DashboardMixin, ModelAdmin):
    list_display = ["created_at", "action_badge", "severity_badge", "ip_address", "country_code", "path_short"]
    list_filter = ["action", "severity", "country_code", "created_at"]
    search_fields = ["ip_address", "path", "details", "user_email"]
    readonly_fields = [
        "ip_address",
        "country_code",
        "action",
        "severity",
        "path",
        "method",
        "user_agent",
        "details",
        "user_email",
        "created_at",
    ]
    ordering = ["-created_at"]

    ACTION_COLORS = {
        "COUNTRY_BLOCK": "#fd7e14",
        "COUNTRY_WHITELIST_BLOCK": "#fd7e14",
        "IP_BLOCK": "#dc3545",
        "EMAIL_BLOCK": "#6f42c1",
        "DOMAIN_BLOCK": "#6c757d",
        "USER_AGENT_BLOCK": "#6c757d",
        "PATH_BLOCK": "#e83e8c",
        "RATE_LIMIT": "#0d6efd",
        "AXES_LOCK": "#dc3545",
        "SUSPICIOUS_LOGIN": "#ffc107",
        "AUTO_BLOCK_IP": "#dc3545",
        "AUTO_BLOCK_COUNTRY": "#dc3545",
        "SIGNATURE_MATCH": "#d63384",
        "PASSIVE_ALERT": "#20c997",
        "CREDENTIAL_STUFFING": "#dc3545",
        "PWNED_PASSWORD": "#fd7e14",
        "HONEYPOT": "#dc3545",
        "FAKE_CRAWLER": "#e83e8c",
        "AGENTIC_ATTACK": "#dc3545",
        "ROTATING_PROBE": "#dc3545",
        "PRIVATE_PATH": "#dc3545",
        "ORIGIN_BYPASS": "#dc3545",
    }

    SEVERITY_COLORS = {
        "low": "#28a745",
        "medium": "#ffc107",
        "high": "#fd7e14",
        "critical": "#dc3545",
    }

    @admin.display(description="Action")
    def action_badge(self, obj):
        color = self.ACTION_COLORS.get(obj.action, "#6c757d")
        return format_html("<span style=\"color: {};\">{}</span>", color, obj.get_action_display())

    @admin.display(description="Severity")
    def severity_badge(self, obj):
        color = self.SEVERITY_COLORS.get(obj.severity, "#6c757d")
        return format_html("<span style=\"color: {};\">&#9679;</span> {}", color, obj.severity.upper())

    @admin.display(description="Path")
    def path_short(self, obj):
        return obj.path[:40] + "..." if len(obj.path) > 40 else obj.path

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(SecurityLogSeal)
class SecurityLogSealAdmin(ModelAdmin):
    list_display = ["created_at", "first_id", "last_id", "row_count", "algorithm"]
    list_filter = ["algorithm", "created_at"]
    readonly_fields = ["first_id", "last_id", "row_count", "previous_digest", "digest", "algorithm", "signature"]
    ordering = ["-first_id"]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
