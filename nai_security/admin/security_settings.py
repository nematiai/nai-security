from django.contrib import admin

from ..models import SecuritySettings
from .base import ModelAdmin
from .circuit_breaker import reset_circuit_breaker
from .core_fieldsets import CORE_FIELDSETS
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

    fieldsets: tuple = CORE_FIELDSETS + SIGNUP_FIELDSETS + RESPONSE_FIELDSETS
    readonly_fields = ['auto_response_tripped', 'auto_response_tripped_at']
    actions = [reset_circuit_breaker]

    def has_add_permission(self, request):
        return not SecuritySettings.objects.exists()

    def has_delete_permission(self, request, obj=None):
        return False
