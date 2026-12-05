"""Deploy checks added in 2.4.0: W013 security.txt, W014 Celery pickle, W015 legacy cookie salt,
W016 staff accounts without a second factor, W017 no custom 500 page."""

from datetime import UTC, datetime, timedelta

import django
from django.apps import apps
from django.conf import settings
from django.core.checks import Tags, Warning, register
from django.db import DatabaseError
from django.template import TemplateDoesNotExist, loader

CELERY_SETTINGS = ('CELERY_ACCEPT_CONTENT', 'CELERY_TASK_SERIALIZER', 'CELERY_RESULT_SERIALIZER',
                   'CELERY_RESULT_ACCEPT_CONTENT', 'CELERY_EVENT_SERIALIZER')  # fmt: skip


def _warn(msg, hint, id):
    return [Warning(msg, hint=hint, id=f"nai_security.{id}")]


@register(Tags.security, deploy=True)
def check_security_txt(app_configs, **kwargs):
    fields = getattr(settings, 'NAI_SECURITY_SECURITY_TXT', None)
    if not fields:
        return []
    hint = "RFC 9116: Contact and Expires are required; keep Expires under a year ahead and renew it."
    if not fields.get('Contact') or not fields.get('Expires'):
        return _warn("NAI_SECURITY_SECURITY_TXT lacks Contact or Expires.", hint, 'W013')
    expires = fields['Expires']
    if not isinstance(expires, datetime):
        try:
            expires = datetime.fromisoformat(str(expires).replace('Z', '+00:00').replace('z', '+00:00'))
        except ValueError:
            return _warn(f"security.txt Expires {expires!r} is not an ISO 8601 date.", hint, 'W013')
    expires = expires if expires.tzinfo else expires.replace(tzinfo=UTC)
    now = datetime.now(UTC)
    if expires < now:
        return _warn("security.txt has expired.", hint, 'W013')
    if expires > now + timedelta(days=366):
        return _warn("security.txt Expires is more than a year ahead.", hint, 'W013')
    return []


@register(Tags.security, deploy=True)
def check_celery_pickle(app_configs, **kwargs):
    hits = [name for name in CELERY_SETTINGS if 'pickle' in str(getattr(settings, name, '')).lower()]
    if not hits:
        return []
    return _warn(
        f"Celery accepts pickle: {', '.join(hits)}.",
        "Anyone who can write to the broker can run code on every worker through a pickled message. "
        "Use 'json'. (Settings read with the CELERY_ namespace.)",
        'W014',
    )


@register(Tags.security, deploy=True)
def check_legacy_cookie_salt(app_configs, **kwargs):
    if django.VERSION < (6, 1) or not getattr(settings, 'SIGNED_COOKIE_LEGACY_SALT_FALLBACK', False):
        return []
    return _warn(
        "SIGNED_COOKIE_LEGACY_SALT_FALLBACK is on, so signed cookies under the old ambiguous salt still verify.",
        "It is a transitional setting for Django 6.1 upgrades: remove it once old cookies have expired.",
        'W015',
    )


def _staff_without_mfa():
    from django.contrib.auth import get_user_model
    from django.db.models import Q

    staff = get_user_model().objects.filter(Q(is_staff=True) | Q(is_superuser=True), is_active=True)
    if apps.is_installed('allauth.mfa'):
        from allauth.mfa.models import Authenticator

        return staff.exclude(pk__in=Authenticator.objects.values('user_id')).count()
    if apps.is_installed('django_otp'):
        from django_otp import devices_for_user

        return sum(1 for user in staff if not any(devices_for_user(user, confirmed=True)))
    return None


@register(Tags.security, deploy=True)
def check_staff_mfa(app_configs, **kwargs):
    try:
        missing = _staff_without_mfa()
    except (DatabaseError, LookupError, ValueError, TypeError):
        return []
    hint = "Admin accounts are the ones worth phishing; give each a second factor (allauth.mfa or django-otp)."
    if missing is None:
        return _warn("No MFA app is installed, so staff sign in with a password alone.", hint, 'W016')
    if missing:
        return _warn(f"{missing} active staff account(s) have no second factor.", hint, 'W016')
    return []


@register(Tags.security, deploy=True)
def check_custom_500(app_configs, **kwargs):
    try:
        loader.get_template('500.html')
        return []
    except TemplateDoesNotExist:
        pass
    from importlib import import_module

    from django.urls import get_urlconf

    urlconf = get_urlconf() or settings.ROOT_URLCONF
    try:
        if getattr(import_module(urlconf) if isinstance(urlconf, str) else urlconf, 'handler500', None):
            return []
    except ImportError:
        return []
    return _warn(
        "No 500.html template and no handler500: errors show Django's bare page.",
        "Add a 500.html that gives a support route and no internals, so an outage reads as an outage.",
        'W017',
    )
