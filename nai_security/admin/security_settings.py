from django.contrib import admin

from ..models import SecuritySettings
from .base import ModelAdmin
from .circuit_breaker import reset_circuit_breaker
from .core_fieldsets import CORE_FIELDSETS
from .security_settings_form import SecuritySettingsForm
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

    form = SecuritySettingsForm
    fieldsets: tuple = CORE_FIELDSETS + SIGNUP_FIELDSETS + RESPONSE_FIELDSETS
    readonly_fields = ['auto_response_tripped', 'auto_response_tripped_at']
    actions = [reset_circuit_breaker]

    def get_form(self, request, obj=None, **kwargs):
        form = super().get_form(request, obj, **kwargs)
        form.request = request
        return form

    def has_add_permission(self, request):
        return not SecuritySettings.objects.exists()

    def has_delete_permission(self, request, obj=None):
        return False
