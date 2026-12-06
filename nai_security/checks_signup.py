"""Deploy checks for signup protection and automated response."""

from django.conf import settings
from django.core.checks import Tags, Warning, register
from django.db import DatabaseError


def _settings_row():
    from .models import SecuritySettings

    try:
        return SecuritySettings.get_settings()
    except DatabaseError:
        return None


@register(Tags.security, deploy=True)
def check_captcha_secret(app_configs, **kwargs):
    from .signup.captcha import PROVIDERS, TurnstileProvider

    row = _settings_row()
    provider = settings.NAI_SECURITY_CAPTCHA_PROVIDER
    if not row or not row.captcha_enabled or PROVIDERS.get(provider) is not TurnstileProvider:
        return []
    if settings.NAI_SECURITY_TURNSTILE_SECRET_KEY:
        return []
    return [
        Warning(
            "captcha_enabled is on but NAI_SECURITY_TURNSTILE_SECRET_KEY is not set.",
            hint="Every verify_captcha call fails closed, whatever captcha_fail_open says. Set the secret "
            "in Django settings from the environment.",
            id="nai_security.W018",
        )
    ]


@register(Tags.security, deploy=True)
def check_mx_dependency(app_configs, **kwargs):
    row = _settings_row()
    if not row or not row.mx_check_enabled:
        return []
    try:
        import dns.resolver  # noqa: F401
    except ImportError:
        return [
            Warning(
                "mx_check_enabled is on but dnspython is not installed.",
                hint="Every domain passes the MX check. Install nai-security[dns].",
                id="nai_security.W020",
            )
        ]
    return []


@register(Tags.security, deploy=True)
def check_altcha_dependency(app_configs, **kwargs):
    row = _settings_row()
    if not row or not row.captcha_enabled or settings.NAI_SECURITY_CAPTCHA_PROVIDER != 'altcha':
        return []
    try:
        import altcha  # noqa: F401
    except ImportError:
        return [
            Warning(
                "NAI_SECURITY_CAPTCHA_PROVIDER is 'altcha' but the altcha package is not installed.",
                hint="Every CAPTCHA fails closed and the puzzle endpoint errors. Install nai-security[altcha].",
                id="nai_security.W027",
            )
        ]
    return []


NOTIFYING = ('notify_on_auto_block', 'auto_response_enabled', 'unverified_expiry_enabled')


@register(Tags.security, deploy=True)
def check_notification_channel(app_configs, **kwargs):
    from .alerts import channels

    row = _settings_row()
    wanted = [name for name in NOTIFYING if row and getattr(row, name)]
    if not wanted or channels(row):
        return []
    return [
        Warning(
            f"{', '.join(wanted)} is on but no notification channel is configured; every alert is dropped.",
            hint="Set SecuritySettings.notification_email (and a working mail setup), or telegram_notifications "
            "with NAI_SECURITY_TELEGRAM_BOT_TOKEN and NAI_SECURITY_TELEGRAM_CHAT_ID.",
            id="nai_security.W019",
        )
    ]


HOOK_SETTINGS = (
    'NAI_SECURITY_PROTECTED_ACCOUNT_CHECK',
    'NAI_SECURITY_EMAIL_VERIFIED_CHECK',
    'NAI_SECURITY_CAPTCHA_PROVIDER',
)


@register(Tags.security, deploy=True)
def check_account_hooks(app_configs, **kwargs):
    from django.utils.module_loading import import_string

    from .response.accounts import verification_available
    from .signup.captcha import PROVIDERS

    found = []
    for name in HOOK_SETTINGS:
        path = getattr(settings, name)
        if not path or path in PROVIDERS:
            continue
        try:
            import_string(path)
        except ImportError:
            found.append(Warning(f"{name} = {path!r} cannot be imported.", id="nai_security.W021"))
    row = _settings_row()
    if row and row.unverified_expiry_enabled and not verification_available():
        found.append(
            Warning(
                "unverified_expiry_enabled is on but nothing says which accounts are verified.",
                hint="Install django-allauth or set NAI_SECURITY_EMAIL_VERIFIED_CHECK; until then nothing expires.",
                id="nai_security.W022",
            )
        )
    return found
