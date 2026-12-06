from django.contrib import admin
from django.utils import timezone
from django.utils.safestring import mark_safe

from ..block_counts import RULE_KEY, buffered
from ..models import AllowedCountry, RateLimitRule, WhitelistedIP, WhitelistedUser
from .base import ModelAdmin


@admin.register(WhitelistedIP)
class WhitelistedIPAdmin(ModelAdmin):
    list_display = ["ip_address", "description", "is_active", "created_by", "created_at"]
    list_filter = ["is_active", "created_at"]
    search_fields = ["ip_address", "description"]
    list_editable = ["is_active"]
    ordering = ["-created_at"]


@admin.register(WhitelistedUser)
class WhitelistedUserAdmin(ModelAdmin):
    list_display = ["user", "exemption_type", "status_badge", "expires_at", "created_at"]
    list_filter = ["exemption_type", "is_active", "created_at"]
    search_fields = ["user__username", "user__email", "reason"]
    readonly_fields = ["created_at", "created_by"]
    # raw_id, not autocomplete: admin.E040 would force every consumer's own
    # user ModelAdmin to define search_fields or their whole admin fails to boot.
    raw_id_fields = ["user"]

    fieldsets = (
        ("User", {"fields": ("user", "exemption_type")}),
        ("Settings", {"fields": ("is_active", "expires_at", "reason")}),
        ("Audit", {"fields": ("created_at", "created_by"), "classes": ("collapse",)}),
    )

    def save_model(self, request, obj, form, change):
        if not change:
            obj.created_by = request.user
        super().save_model(request, obj, form, change)

    @admin.display(description="Status")
    def status_badge(self, obj):
        if not obj.is_active:
            return mark_safe("<span style=\"color: red;\">Inactive</span>")
        if obj.expires_at and obj.expires_at < timezone.now():
            return mark_safe("<span style=\"color: orange;\">Expired</span>")
        return mark_safe("<span style=\"color: green;\">Active</span>")


@admin.register(AllowedCountry)
class AllowedCountryAdmin(ModelAdmin):
    list_display = ["code", "name", "is_active", "created_at"]
    list_filter = ["is_active"]
    search_fields = ["code", "name"]
    list_editable = ["is_active"]
    ordering = ["name"]


@admin.register(RateLimitRule)
class RateLimitRuleAdmin(ModelAdmin):
    list_display = ["name", "path_pattern", "method", "rate", "key_by", "sliding_window", "is_active", "blocks"]
    list_filter = ["is_active", "method", "rate", "key_by"]
    search_fields = ["name", "path_pattern"]
    list_editable = ["is_active", "rate"]
    ordering = ["path_pattern"]

    @admin.display(description="Blocks", ordering="block_count")
    def blocks(self, obj):
        return obj.block_count + buffered(RULE_KEY, obj.pk)
