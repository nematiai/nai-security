from django.contrib import admin
from django.utils.html import format_html
from django.utils.safestring import mark_safe

from ..models import LoginHistory, SecurityLog
from .base import ModelAdmin


@admin.register(LoginHistory)
class LoginHistoryAdmin(ModelAdmin):
    list_display = ["created_at", "user", "ip_address", "country_code", "device_type", "suspicious_badge"]
    list_filter = ["is_suspicious", "country_code", "device_type", "created_at"]
    search_fields = ["user__email", "ip_address", "country_code"]
    readonly_fields = [
        "user", "ip_address", "country_code", "city", "user_agent",
        "device_type", "browser", "os", "is_suspicious", "suspicious_reason",
        "session_key", "created_at",
    ]
    ordering = ["-created_at"]

    def suspicious_badge(self, obj):
        if obj.is_suspicious:
            return format_html(
                "<span style=\"color: red;\" title=\"{}\">WARNING</span>",
                obj.suspicious_reason,
            )
        return mark_safe("<span style=\"color: green;\">OK</span>")
    suspicious_badge.short_description = "Suspicious"

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(SecurityLog)
class SecurityLogAdmin(ModelAdmin):
    list_display = ["created_at", "action_badge", "severity_badge", "ip_address", "country_code", "path_short"]
    list_filter = ["action", "severity", "country_code", "created_at"]
    search_fields = ["ip_address", "path", "details", "user_email"]
    readonly_fields = [
        "ip_address", "country_code", "action", "severity", "path",
        "method", "user_agent", "details", "user_email", "created_at",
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
    }

    SEVERITY_COLORS = {
        "low": "#28a745",
        "medium": "#ffc107",
        "high": "#fd7e14",
        "critical": "#dc3545",
    }

    def action_badge(self, obj):
        color = self.ACTION_COLORS.get(obj.action, "#6c757d")
        return format_html("<span style=\"color: {};\">{}</span>", color, obj.get_action_display())
    action_badge.short_description = "Action"

    def severity_badge(self, obj):
        color = self.SEVERITY_COLORS.get(obj.severity, "#6c757d")
        return format_html("<span style=\"color: {};\">&#9679;</span> {}", color, obj.severity.upper())
    severity_badge.short_description = "Severity"

    def path_short(self, obj):
        return obj.path[:40] + "..." if len(obj.path) > 40 else obj.path
    path_short.short_description = "Path"

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
