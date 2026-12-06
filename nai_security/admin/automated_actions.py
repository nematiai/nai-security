from django.contrib import admin, messages

from ..models import AutomatedAction
from .base import ModelAdmin


@admin.register(AutomatedAction)
class AutomatedActionAdmin(ModelAdmin):
    """The audit trail of automated decisions: read-only, never deletable, and revertible."""

    list_display = ["created_at", "action", "dry_run", "user", "score", "source", "reverted_at", "reverted_by"]
    list_filter = ["action", "dry_run", "source", "created_at"]
    list_select_related = ["user", "reverted_by"]
    date_hierarchy = "created_at"
    actions = ["revert_selected"]

    def get_readonly_fields(self, request, obj=None):
        return [field.name for field in AutomatedAction._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    @admin.action(description="Revert: re-activate the account", permissions=["change"])
    def revert_selected(self, request, queryset):
        entries = list(queryset)
        done = sum(1 for entry in entries if entry.revert(request.user))
        self.message_user(
            request,
            f"Re-activated {done} account(s); {len(entries) - done} skipped (alerts, dry-runs or already reverted).",
            messages.SUCCESS,
        )
