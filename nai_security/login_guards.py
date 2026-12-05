"""Failed-login detectors. Both count in the shared cache with atomic add/incr, so concurrent
workers cannot lose each other's counts: a read-modify-write dict did, under exactly the load
these detectors exist for."""

import hashlib
import logging

from django.contrib.auth import get_user_model
from django.contrib.auth.signals import user_login_failed
from django.dispatch import receiver

from .alerts import send_alert
from .cache import cache, distinct
from .models import SecurityLog, SecuritySettings
from .networks import ip_group
from .services.auto_blocker import AutoBlocker
from .utils import get_client_ip

logger = logging.getLogger(__name__)


def _username(credentials) -> str:
    keys = ('username', 'email', get_user_model().USERNAME_FIELD)
    return next((str(credentials[k]) for k in keys if credentials.get(k)), '').strip().lower()


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:16]


@receiver(user_login_failed)
def block_username_spray(sender, credentials, request=None, **kwargs):
    """Block an IP that fails logins for auto_block_spray_usernames different usernames
    within the window; axes locks per username, so a spray across accounts never trips it."""
    if request is None or request.headers.get('Sec-Fetch-Site') in ('cross-site', 'same-site'):
        return
    try:
        settings = SecuritySettings.get_settings()
        username = _username(credentials)
        if not settings.auto_block_spray_usernames or not username:
            return
        ip_address = get_client_ip(request)
        minutes = settings.auto_block_spray_window_minutes
        seen = distinct(f"sec_spray:{ip_group(ip_address)}", _digest(username), minutes * 60)
        if seen >= settings.auto_block_spray_usernames:
            AutoBlocker.block_ip(ip_address, f"Username spray: {seen} usernames in {minutes} min", seen)
    except Exception:
        logger.exception("Username spray check failed")


@receiver(user_login_failed)
def detect_credential_stuffing(sender, credentials, request=None, **kwargs):
    """One username failing from many IPs: a distributed attack no per-IP limit sees."""
    if request is None:
        return
    try:
        settings = SecuritySettings.get_settings()
        username = _username(credentials)
        if not settings.credential_stuffing_ips or not username:
            return
        window = settings.credential_stuffing_window_minutes * 60
        scope = f"sec_stuff:{_digest(username)}"
        ip_address = get_client_ip(request)
        sources = distinct(scope, _digest(ip_group(ip_address)), window)
        if sources < settings.credential_stuffing_ips or not cache.add(f"{scope}:alerted", 1, window):
            return
        details = f"{sources} IPs failed logins for one account in {settings.credential_stuffing_window_minutes} min"
        SecurityLog.log_event(
            ip_address=ip_address,
            action='CREDENTIAL_STUFFING',
            path=request.path,
            user_email=username[:254],
            details=details,
        )
        send_alert("Credential stuffing", f"{details}: {username}")
    except Exception:
        logger.exception("Credential stuffing check failed")
