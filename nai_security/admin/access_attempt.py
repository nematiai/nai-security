import logging

from django.contrib import admin

from .base import AXES_INSTALLED, ModelAdmin, axes_reset

logger = logging.getLogger(__name__)

if AXES_INSTALLED:
    from axes.models import AccessAttempt

    @admin.register(AccessAttempt)
    class AccessAttemptAdmin(ModelAdmin):
        """Re-registers axes' AccessAttempt with an Unlock action calling
        axes.utils.reset() — the official API to clear lockout state."""

        list_display = [
            "username",
            "ip_address",
            "user_agent_short",
            "failures_since_start",
            "attempt_time",
        ]
        list_filter = ["attempt_time"]
        search_fields = ["username", "ip_address", "user_agent"]
        readonly_fields = [
            "username",
            "ip_address",
            "user_agent",
            "get_data",
            "post_data",
            "http_accept",
            "path_info",
            "failures_since_start",
            "attempt_time",
        ]
        ordering = ["-attempt_time"]
        actions = ["unlock_selected"]

        @admin.display(description="User Agent")
        def user_agent_short(self, obj):
            ua = obj.user_agent or ""
            return ua[:60] + "..." if len(ua) > 60 else ua

        @admin.action(description="Unlock selected (reset axes lockout)")
        def unlock_selected(self, request, queryset):
            total = 0
            seen = set()
            for attempt in queryset:
                key = (attempt.username, attempt.ip_address)
                if key in seen:
                    continue
                seen.add(key)
                try:
                    total += axes_reset(username=attempt.username, ip=attempt.ip_address) or 0
                except Exception:
                    logger.exception("axes reset failed for %s / %s", attempt.username, attempt.ip_address)
                    continue
            self.message_user(
                request,
                f"Unlock complete — {total} AccessAttempt row(s) reset for {len(seen)} user/IP pair(s).",
            )

        def has_add_permission(self, request):
            return False
