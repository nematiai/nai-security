"""Breached-password checks on Have I Been Pwned's range API. k-anonymity: only the first five
hex characters of the password's SHA-1 leave the server, and padding hides the answer size."""

import hashlib
import logging

import requests
from django.conf import settings
from django.contrib.auth.signals import user_logged_in
from django.core.exceptions import ValidationError
from django.dispatch import receiver

from .models import SecurityLog, SecuritySettings
from .utils import get_client_ip

logger = logging.getLogger(__name__)

RANGE_URL = 'https://api.pwnedpasswords.com/range/{prefix}'
SESSION_KEY = 'nai_security_pwned_password'


def sha1_hex(password: str) -> str:
    return hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()


def breach_count(digest: str) -> int | None:
    """Times the password appeared in breaches; None when the API cannot be reached."""
    prefix, suffix = digest[:5], digest[5:]
    try:
        response = requests.get(
            RANGE_URL.format(prefix=prefix),
            headers={'Add-Padding': 'true', 'User-Agent': 'nai-security'},
            timeout=float(settings.NAI_SECURITY_PWNED_TIMEOUT),
        )
        response.raise_for_status()
    except requests.RequestException:
        logger.warning("Pwned Passwords API unreachable; password not checked")
        return None
    for line in response.text.splitlines():
        candidate, _, count = line.strip().partition(':')
        if candidate == suffix:
            return int(count or 0)
    return 0


class PwnedPasswordBackend:
    """Authenticates nobody. First in AUTHENTICATION_BACKENDS, it keeps the password's SHA-1 on the
    request so the check runs only after a successful login, never once per failed guess."""

    def authenticate(self, request, username=None, password=None, **kwargs):
        if request is not None and password:
            request._nai_password_sha1 = sha1_hex(password)

    def get_user(self, user_id):
        return None


class PwnedPasswordValidator:
    """AUTH_PASSWORD_VALIDATORS entry: refuse a new password seen in a breach. Fails open if the API is down."""

    def validate(self, password, user=None):
        if breach_count(sha1_hex(password)):
            raise ValidationError(
                "This password has appeared in a data breach. Choose a different one.", code='password_pwned'
            )

    def get_help_text(self):
        return "Your password must not appear in a known data breach."


@receiver(user_logged_in)
def check_password_on_login(sender, request, user, **kwargs):
    digest = getattr(request, '_nai_password_sha1', None)
    if not digest:
        return
    request._nai_password_sha1 = None
    try:
        if not SecuritySettings.get_settings().check_pwned_passwords:
            return
        count = breach_count(digest)
        if not count:
            return
        if hasattr(request, 'session'):
            request.session[SESSION_KEY] = count
        SecurityLog.log_event(
            ip_address=get_client_ip(request),
            action='PWNED_PASSWORD',
            path=request.path,
            user_email=getattr(user, 'email', '') or '',
            details=f"Password seen {count} times in breaches",
        )
    except Exception:
        logger.exception("Pwned password check failed")
