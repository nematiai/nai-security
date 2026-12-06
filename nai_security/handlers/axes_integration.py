"""Axes integration: settings that follow SecuritySettings, not the settings file.

AXES_FAILURE_LIMIT is a per-request callable; AXES_COOLOFF_TIME and
AXES_USE_ATTEMPT_EXPIRATION are process-local, so we refresh them from
SecuritySettings (shared Django cache) on each handler call, not only on save.
"""

import logging
import time
from datetime import timedelta

from axes.handlers.database import AxesDatabaseHandler
from django.conf import settings as django_settings
from django.http import HttpRequest

from .axes_whitelist import WhitelistBypassMixin as _WhitelistBypassMixin

logger = logging.getLogger(__name__)

REFRESH_ERROR_LOG_INTERVAL = 60
_last_refresh_error_at = float('-inf')


def get_dynamic_failure_limit(request: HttpRequest, credentials: dict | None = None) -> int:
    """
    Callable for AXES_FAILURE_LIMIT that reads from SecuritySettings.
    Falls back to AXES_FAILURE_LIMIT_DEFAULT if SecuritySettings unavailable.
    """
    try:
        from nai_security.models import SecuritySettings

        settings = SecuritySettings.get_settings()
        return settings.max_login_attempts
    except Exception:  # noqa: BLE001
        return getattr(django_settings, 'AXES_FAILURE_LIMIT_DEFAULT', 5)


def refresh_axes_from_db(startup: bool = False) -> None:
    """Load cooloff/expiry from SecuritySettings into this process's Django settings."""
    try:
        from nai_security.models import SecuritySettings

        sec = SecuritySettings.get_settings()
        if sec.axes_cooloff_minutes > 0:
            django_settings.AXES_COOLOFF_TIME = timedelta(minutes=sec.axes_cooloff_minutes)
        else:
            django_settings.AXES_COOLOFF_TIME = None
        django_settings.AXES_USE_ATTEMPT_EXPIRATION = sec.axes_attempt_expiry_enabled
    except Exception:
        if startup:
            return  # the first request can precede the first migrate; no table yet is normal
        # Throttled, not silenced: this runs on every auth request, so logging each
        # failure would flood, and raising would make a DB blip a login outage.
        global _last_refresh_error_at
        now = time.monotonic()
        if now - _last_refresh_error_at >= REFRESH_ERROR_LOG_INTERVAL:
            _last_refresh_error_at = now
            logger.exception("AXES_SETTINGS_REFRESH_FAILED — axes is on stale settings")


class DynamicAxesHandler(_WhitelistBypassMixin, AxesDatabaseHandler):
    """Axes handler that reads its settings from the SecuritySettings model.

    configure_dynamic_settings() runs at app startup without touching the database:
    AXES_FAILURE_LIMIT becomes a callable and AXES_CLIENT_IP_CALLABLE points at our
    own client-IP resolver. Cooloff/expiry load on the first request (apps.py).
    """

    @classmethod
    def configure_dynamic_settings(cls):
        """
        Configure axes settings to use dynamic values from SecuritySettings.
        Called from NaiSecurityConfig.ready().
        """
        if not hasattr(django_settings, 'AXES_FAILURE_LIMIT_DEFAULT'):
            original_limit = getattr(django_settings, 'AXES_FAILURE_LIMIT', 5)
            django_settings.AXES_FAILURE_LIMIT_DEFAULT = original_limit

        django_settings.AXES_FAILURE_LIMIT = get_dynamic_failure_limit
        # Without this axes keys lockouts on raw REMOTE_ADDR, which behind the reverse
        # proxy this package documents locks the proxy — every user — and never the attacker.
        if not getattr(django_settings, 'AXES_CLIENT_IP_CALLABLE', None):
            django_settings.AXES_CLIENT_IP_CALLABLE = 'nai_security.utils.get_client_ip'

    @classmethod
    def _update_cooloff_time(cls):
        refresh_axes_from_db()

    @classmethod
    def _update_attempt_expiration(cls):
        refresh_axes_from_db()

    def is_allowed(self, request: HttpRequest, credentials: dict | None = None) -> bool:
        """Whitelisted IPs and users are always allowed — short-circuits axes checks."""
        refresh_axes_from_db()
        if self._is_request_whitelisted(request, credentials):
            return True
        return super().is_allowed(request, credentials)

    def is_locked(self, request: HttpRequest, credentials: dict | None = None) -> bool:
        """
        Skip lockout for any whitelisted request.
        axes 8.x renamed `is_already_locked` -> `is_locked` (called from is_allowed
        and from axes.helpers.get_lockout_response).
        """
        refresh_axes_from_db()
        if self._is_request_whitelisted(request, credentials):
            logger.debug("Axes lockout check skipped — whitelisted request")
            return False
        return super().is_locked(request, credentials)

    def user_login_failed(self, sender, credentials, request, **kwargs):
        """Skip recording failures for whitelisted requests — keeps AccessAttempt clean."""
        refresh_axes_from_db()
        if self._is_request_whitelisted(request, credentials):
            logger.debug("Axes failure recording skipped — whitelisted request")
            return
        super().user_login_failed(sender, credentials, request, **kwargs)
