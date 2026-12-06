"""What the library may know about a host's accounts, without importing host models."""

import logging
from importlib import import_module

from django.apps import apps
from django.conf import settings
from django.utils.module_loading import import_string

from ..utils import unexpired

logger = logging.getLogger(__name__)


def email_of(user) -> str:
    return str(getattr(user, user.get_email_field_name(), '') or '')


def _predicate(setting: str):
    path = getattr(settings, setting)
    return import_string(path) if path else None


def verification_available() -> bool:
    return bool(settings.NAI_SECURITY_EMAIL_VERIFIED_CHECK) or apps.is_installed('allauth.account')


def email_verified(user) -> bool:
    """A verified address or a social login: NAI_SECURITY_EMAIL_VERIFIED_CHECK when not empty, else allauth."""
    check = _predicate('NAI_SECURITY_EMAIL_VERIFIED_CHECK')
    if check:
        return bool(check(user))
    return apps.is_installed('allauth.account') and not unverified(type(user).objects.filter(pk=user.pk)).exists()


def unverified(queryset):
    """Narrow a user queryset to accounts allauth knows no verified address or social login for."""
    if not apps.is_installed('allauth.account'):
        return queryset
    from allauth.account.models import EmailAddress

    queryset = queryset.exclude(pk__in=EmailAddress.objects.filter(verified=True).values('user_id'))
    if apps.is_installed('allauth.socialaccount'):
        from allauth.socialaccount.models import SocialAccount

        queryset = queryset.exclude(pk__in=SocialAccount.objects.values('user_id'))
    return queryset


def field_names(model) -> set[str]:
    return {field.name for field in model._meta.get_fields()}


def missing_field(model, *names: str) -> str | None:
    """A run status naming the first of these fields the user model lacks ('no-date_joined'), or None."""
    have = field_names(model)
    return next((f'no-{name}' for name in names if name not in have), None)


def unprivileged(queryset):
    """Drop staff and superusers, by whichever of those fields the user model has."""
    have = field_names(queryset.model)
    return queryset.filter(**{name: False for name in ('is_staff', 'is_superuser') if name in have})


def whitelisted(user):
    """Live, active WhitelistedUser rows for a user, or for OuterRef('pk') inside a subquery."""
    from ..models import WhitelistedUser

    return WhitelistedUser.objects.filter(unexpired(), user=user, is_active=True)


def protection(user) -> str | None:
    """Why this account must never be auto-locked or expired, or None. A failing host check protects."""
    from ..models import AutomatedAction

    if missing_field(type(user), 'is_active'):
        return "the user model has no is_active field"
    if getattr(user, 'is_staff', False) or getattr(user, 'is_superuser', False):
        return "staff account"
    if whitelisted(user).exists():
        return "whitelisted user"
    try:
        check = _predicate('NAI_SECURITY_PROTECTED_ACCOUNT_CHECK')
        if check and check(user):
            return "protected by the host"
    except Exception:
        logger.exception("NAI_SECURITY_PROTECTED_ACCOUNT_CHECK failed; treating the account as protected")
        return "protection check failed"
    if AutomatedAction.objects.filter(user=user, reverted_at__isnull=False).exists():
        return "a person reverted an earlier automated action"
    return None


def deactivate(user) -> None:
    """Set is_active=False and delete the sessions nai-security recorded at login; ModelBackend refuses
    inactive users, so other sessions end on their next request. Token auth: revoke in account_flagged."""
    from ..models import LoginHistory

    type(user).objects.filter(pk=user.pk).update(is_active=False)
    user.is_active = False
    store = import_module(settings.SESSION_ENGINE).SessionStore
    keys = LoginHistory.objects.filter(user=user).exclude(session_key='').values_list('session_key', flat=True)
    for key in set(keys):
        try:
            store(session_key=key).delete()
        except Exception:
            logger.warning("A session of user #%s was not deleted", user.pk, exc_info=True)
