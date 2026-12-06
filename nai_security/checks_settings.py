"""Deployment checks for Django settings that Django's own security checks never look at."""

from django.conf import settings
from django.core.checks import Tags, Warning, register

UPLOAD_LIMITS = ('DATA_UPLOAD_MAX_MEMORY_SIZE', 'DATA_UPLOAD_MAX_NUMBER_FIELDS', 'DATA_UPLOAD_MAX_NUMBER_FILES')
WEAK_HASHERS = frozenset(
    {
        'MD5PasswordHasher',
        'UnsaltedMD5PasswordHasher',
        'SHA1PasswordHasher',
        'UnsaltedSHA1PasswordHasher',
        'CryptPasswordHasher',
    }
)
SAMESITE_COOKIES = ('SESSION_COOKIE_SAMESITE', 'CSRF_COOKIE_SAMESITE')


@register(Tags.security, deploy=True)
def check_upload_limits(app_configs, **kwargs):
    off = [name for name in UPLOAD_LIMITS if getattr(settings, name) is None]
    if not off:
        return []
    return [
        Warning(
            f"{', '.join(off)} {'is' if len(off) == 1 else 'are'} None, which turns that request limit off.",
            hint="One request can then carry an unbounded body, field count or file count and exhaust "
            "memory or CPU. Set a number; Django's defaults are 2.5 MB, 1000 fields and 100 files.",
            id='nai_security.W023',
        )
    ]


@register(Tags.security, deploy=True)
def check_password_hasher(app_configs, **kwargs):
    first = settings.PASSWORD_HASHERS[0] if settings.PASSWORD_HASHERS else ''
    if first.rsplit('.', 1)[-1] not in WEAK_HASHERS:
        return []
    return [
        Warning(
            f"PASSWORD_HASHERS starts with {first}, so every new or changed password is stored with a weak hash.",
            hint="Django hashes with the first entry. A fast hasher belongs in test settings only; put "
            "Argon2PasswordHasher (argon2-cffi) or PBKDF2PasswordHasher first.",
            id='nai_security.W024',
        )
    ]


def _cross_site(value) -> bool:
    return value in (False, None) or str(value).lower() == 'none'


@register(Tags.security, deploy=True)
def check_samesite_cookies(app_configs, **kwargs):
    loose = [name for name in SAMESITE_COOKIES if _cross_site(getattr(settings, name))]
    if not loose:
        return []
    return [
        Warning(
            f"{', '.join(loose)} lets the cookie travel on cross-site requests.",
            hint="'None' sends it on every cross-site request and False leaves the choice to the browser. "
            "Use 'Lax' (Django's default) or 'Strict'; silence this check only for a deliberate cross-site embed.",
            id='nai_security.W025',
        )
    ]


@register(Tags.security, deploy=True)
def check_forwarded_host(app_configs, **kwargs):
    from .proxy import approved_proxies
    from .utils import trusted_proxy_depth

    if not settings.USE_X_FORWARDED_HOST or (trusted_proxy_depth() and approved_proxies()):
        return []
    return [
        Warning(
            'USE_X_FORWARDED_HOST is on but no trusted reverse proxy is configured.',
            hint="Django then takes the Host from X-Forwarded-Host, which the client sets when no proxy "
            "overwrites it: poisoned password-reset links and cache keys. Turn it off, or set "
            "NAI_SECURITY_TRUST_PROXY_HEADERS and NAI_SECURITY_APPROVED_PROXIES for the proxy that sets it.",
            id='nai_security.W026',
        )
    ]
