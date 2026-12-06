import logging

from django.apps import AppConfig, apps
from django.core.signals import request_started

AXES_FIRST_REQUEST_UID = 'nai_security.axes_first_request'
ALERT_CHANNEL_UID = 'nai_security.alert_channel_check'


def load_axes_settings_on_first_request(**kwargs):
    request_started.disconnect(dispatch_uid=AXES_FIRST_REQUEST_UID)
    from .handlers.axes_integration import refresh_axes_from_db

    refresh_axes_from_db(startup=True)


def warn_unreachable_alerts_once(**kwargs):
    """The first request logs what check --deploy would: alerts enabled with nowhere to send them."""
    request_started.disconnect(dispatch_uid=ALERT_CHANNEL_UID)
    from .checks_signup import check_notification_channel

    for warning in check_notification_channel(None):
        logging.getLogger('nai_security').warning("%s %s", warning.msg, warning.hint)


class NaiSecurityConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'nai_security'
    verbose_name = 'NAI Security'

    def ready(self):
        from .conf import validate

        validate()
        from . import checks, signals  # noqa: F401
        from .response.hooks import connect_allauth

        connect_allauth()
        request_started.connect(warn_unreachable_alerts_once, dispatch_uid=ALERT_CHANNEL_UID)

        if apps.is_installed('axes'):
            from .handlers.axes_integration import DynamicAxesHandler

            DynamicAxesHandler.configure_dynamic_settings()
            request_started.connect(load_axes_settings_on_first_request, dispatch_uid=AXES_FIRST_REQUEST_UID)
