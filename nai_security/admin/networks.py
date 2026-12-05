from django.contrib import admin
from django.template.response import TemplateResponse
from django.urls import path

from ..models import BlockedNetwork
from .base import ModelAdmin


@admin.register(BlockedNetwork)
class BlockedNetworkAdmin(ModelAdmin):
    list_display = ["cidr", "source", "is_active", "is_auto_blocked", "offense_count", "expires_at", "created_at"]
    list_filter = ["source", "is_active", "is_auto_blocked"]
    search_fields = ["cidr", "reason"]
    list_editable = ["is_active"]
    readonly_fields = ["edge_rule_id", "offense_count", "block_count"]
    ordering = ["-created_at"]


class DashboardMixin:
    """Adds <admin>/nai_security/securitylog/dashboard/: the last 24 h and 14 days at a glance."""

    def get_urls(self):
        view = self.admin_site.admin_view(self.dashboard_view)
        return [path("dashboard/", view, name="nai_security_dashboard"), *super().get_urls()]

    def dashboard_view(self, request):
        from ..dashboard import dashboard_context

        if not self.has_view_permission(request):
            from django.core.exceptions import PermissionDenied

            raise PermissionDenied
        context = {**self.admin_site.each_context(request), "title": "Security dashboard", **dashboard_context()}
        return TemplateResponse(request, "nai_security/dashboard.html", context)
