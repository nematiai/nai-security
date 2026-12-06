"""When accounts are scored: at signup (the host's call, or allauth's user_signed_up), at every login,
and in the periodic sweep of recent accounts."""

import logging
from datetime import timedelta

from django.apps import apps
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.signals import user_logged_in
from django.dispatch import receiver
from django.utils import timezone

from ..models import AutomatedAction, SecuritySettings
from ..utils import get_client_ip
from .accounts import missing_field
from .actions import respond
from .scoring import score_account

logger = logging.getLogger(__name__)


def evaluate_account(user, ip: str | None = None, source: str = 'api') -> AutomatedAction | None:
    """Score the account and respond to the score. Call it from your signup flow with source='signup'
    and the signup IP. Returns the AutomatedAction taken, or None."""
    row = SecuritySettings.get_settings()
    if not row.auto_response_enabled or user is None or not user.is_active:
        return None
    score, reasons = score_account(user, row, signup_ip=ip if source == 'signup' else None)
    return respond(row, user, score, reasons, source, ip)


def _safely(user, request, source):
    try:
        evaluate_account(user, ip=get_client_ip(request) if request is not None else None, source=source)
    except Exception:
        logger.exception("Account risk evaluation failed")


@receiver(user_logged_in, dispatch_uid='nai_security.login_risk')
def evaluate_on_login(sender, request=None, user=None, **kwargs):
    _safely(user, request, 'login')


def evaluate_on_allauth_signup(sender, request=None, user=None, **kwargs):
    _safely(user, request, 'signup')


def connect_allauth() -> None:
    if apps.is_installed('allauth.account'):
        from allauth.account.signals import user_signed_up

        user_signed_up.connect(evaluate_on_allauth_signup, dispatch_uid='nai_security.signup_risk')


def sweep_recent_accounts() -> dict:
    row = SecuritySettings.get_settings()
    if not row.auto_response_enabled:
        return {'status': 'disabled'}
    user_model = get_user_model()
    missing = missing_field(user_model, 'is_active', 'date_joined')
    if missing:
        return {'status': missing}
    since = timezone.now() - timedelta(days=row.risk_sweep_days)
    batch = int(settings.NAI_SECURITY_SWEEP_BATCH)
    users = list(user_model.objects.filter(is_active=True, date_joined__gte=since).order_by('-date_joined')[:batch])
    acted = 0
    for user in users:
        try:
            acted += evaluate_account(user, source='sweep') is not None
        except Exception:
            logger.exception("Risk sweep skipped user #%s", user.pk)
    return {'status': 'success', 'scanned': len(users), 'acted': acted}
