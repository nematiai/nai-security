from django.apps import AppConfig, apps
from django.core.signals import request_started

AXES_FIRST_REQUEST_UID = 'nai_security.axes_first_request'


def load_axes_settings_on_first_request(**kwargs):
    request_started.disconnect(dispatch_uid=AXES_FIRST_REQUEST_UID)
    from .handlers.axes_integration import refresh_axes_from_db

    refresh_axes_from_db(startup=True)


class NaiSecurityConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'nai_security'
    verbose_name = 'NAI Security'

    def ready(self):
        from . import checks, signals  # noqa: F401

        if apps.is_installed('axes'):
            from .handlers.axes_integration import DynamicAxesHandler

            DynamicAxesHandler.configure_dynamic_settings()
            request_started.connect(load_axes_settings_on_first_request, dispatch_uid=AXES_FIRST_REQUEST_UID)
