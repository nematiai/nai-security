from django.contrib import admin
from django.utils.html import format_html
from django.utils.safestring import mark_safe

from ..block_counts import UA_KEY, buffered
from ..models import (
    BlockedCountry,
    BlockedDomain,
    BlockedEmail,
    BlockedIP,
    BlockedUserAgent,
)
from .base import IMPORT_EXPORT_BASES, ModelAdmin, resources

if resources is not None:

    class BlockedEmailResource(resources.ModelResource):
        class Meta:
            model = BlockedEmail
            fields = ("id", "email", "reason", "is_active", "is_auto_blocked", "created_at")
            import_id_fields = ("email",)

    class BlockedDomainResource(resources.ModelResource):
        class Meta:
            model = BlockedDomain
            fields = ("id", "domain", "domain_type", "include_subdomains", "reason", "is_active", "created_at")
            import_id_fields = ("domain",)
else:
    BlockedEmailResource = None  # type: ignore[misc, assignment]
    BlockedDomainResource = None  # type: ignore[misc, assignment]


@admin.register(BlockedCountry)
class BlockedCountryAdmin(ModelAdmin):
    list_display = ["code", "name", "is_active", "is_auto_blocked", "attack_count", "created_at"]
    list_filter = ["is_active", "is_auto_blocked", "created_at"]
    search_fields = ["code", "name", "reason"]
    list_editable = ["is_active"]
    ordering = ["name"]


@admin.register(BlockedIP)
class BlockedIPAdmin(ModelAdmin):
    list_display = ["ip_address", "is_active", "status_badge", "is_auto_blocked", "country_code", "expires_at"]
    list_filter = ["is_active", "is_auto_blocked", "country_code", "created_at"]
    search_fields = ["ip_address", "reason"]
    list_editable = ["is_active"]
    ordering = ["-created_at"]

    @admin.display(description="Status")
    def status_badge(self, obj):
        if obj.is_expired():
            return mark_safe("<span style=\"color: orange;\">Expired</span>")
        if obj.is_auto_blocked:
            return mark_safe("<span style=\"color: purple;\">Auto</span>")
        if obj.is_active:
            return mark_safe("<span style=\"color: red;\">Blocked</span>")
        return mark_safe("<span style=\"color: gray;\">Inactive</span>")


@admin.register(BlockedEmail)
class BlockedEmailAdmin(*IMPORT_EXPORT_BASES):  # type: ignore[misc]
    resource_class = BlockedEmailResource
    list_display = ["email_display", "is_active", "is_auto_blocked", "reason_short", "created_at"]
    list_filter = ["is_active", "is_auto_blocked", "created_at"]
    search_fields = ["email", "reason"]
    list_editable = ["is_active"]
    ordering = ["-created_at"]

    @admin.display(description="Email")
    def email_display(self, obj):
        icon = "AUTO" if obj.is_auto_blocked else "BLOCK"
        return format_html("<span style=\"color: #dc3545;\">[{}] {}</span>", icon, obj.email)

    @admin.display(description="Reason")
    def reason_short(self, obj):
        if obj.reason and len(obj.reason) > 40:
            return obj.reason[:40] + "..."
        return obj.reason or "-"


@admin.register(BlockedDomain)
class BlockedDomainAdmin(*IMPORT_EXPORT_BASES):  # type: ignore[misc]
    resource_class = BlockedDomainResource
    list_display = ["domain", "domain_type", "include_subdomains", "is_active", "is_auto_synced", "created_at"]
    list_filter = ["is_active", "include_subdomains", "is_auto_synced", "domain_type", "created_at"]
    search_fields = ["domain", "reason"]
    list_editable = ["is_active"]
    ordering = ["domain"]


@admin.register(BlockedUserAgent)
class BlockedUserAgentAdmin(ModelAdmin):
    list_display = ["pattern_short", "block_type", "category", "is_active", "blocks", "is_auto_synced"]
    list_filter = ["is_active", "is_auto_synced", "category", "block_type"]
    search_fields = ["pattern", "description"]
    list_editable = ["is_active"]
    ordering = ["-block_count"]

    @admin.display(description="Blocks", ordering="block_count")
    def blocks(self, obj):
        return obj.block_count + buffered(UA_KEY, obj.pk)

    @admin.display(description="Pattern")
    def pattern_short(self, obj):
        if len(obj.pattern) > 40:
            return obj.pattern[:40] + "..."
        return obj.pattern
