"""The settings contract: every name in SPEC is required and nothing in the package supplies a default.
A missing one stops Django at startup (NaiSecurityConfig.ready) naming it. Import-safe from a host's
settings.py, which fills them from its environment:  globals().update(from_environ())"""

import json
import os
from collections.abc import Callable
from typing import Any


def csv(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.split(',') if item.strip())


def int_csv(value: str) -> tuple[int, ...]:
    return tuple(int(item) for item in csv(value))


def json_object(value: str) -> dict:
    parsed = json.loads(value)
    if not isinstance(parsed, dict):
        raise TypeError("not a JSON object")
    return parsed


SPEC: dict[str, Callable[[str], Any]] = {
    'NAI_SECURITY_TRUST_PROXY_HEADERS': int,
    'NAI_SECURITY_APPROVED_PROXIES': csv,
    'NAI_SECURITY_IPV6_PREFIX': int,
    'NAI_SECURITY_EXEMPT_PATHS': csv,
    'NAI_SECURITY_SETTINGS_CACHE_SECONDS': int,
    'NAI_SECURITY_RULE_CACHE_SECONDS': int,
    'NAI_SECURITY_BLOCK_MISS_CACHE_SECONDS': int,
    'NAI_SECURITY_WHITELIST_CACHE_SECONDS': int,
    'NAI_SECURITY_GEOIP_CACHE_SECONDS': int,
    'NAI_SECURITY_NETWORK_INDEX_MAX_AGE': int,
    'NAI_SECURITY_SIGNATURE_MAX_BYTES': int,
    'NAI_SECURITY_PASSIVE_MAX_BYTES': int,
    'NAI_SECURITY_UA_REGEX_MAX_LENGTH': int,
    'NAI_SECURITY_HONEYPOT_FIELD': str,
    'NAI_SECURITY_STRIP_HEADERS': csv,
    'NAI_SECURITY_BLOCK_COUNT_FLUSH_THRESHOLD': int,
    'NAI_SECURITY_BLOCK_COUNT_TTL': int,
    'NAI_SECURITY_BLOCK_COUNT_FLUSH_SECONDS': int,
    'NAI_SECURITY_BLOCK_COUNT_LOCK_SECONDS': int,
    'GEOIP_PATH': str,
    'NAI_SECURITY_GEOIP_ASN_PATH': str,
    'NAI_SECURITY_HOSTING_ASNS': int_csv,
    'NAI_SECURITY_MAXMIND_ACCOUNT_ID': str,
    'NAI_SECURITY_MAXMIND_LICENSE_KEY': str,
    'NAI_SECURITY_GEOIP_DOWNLOAD_TIMEOUT': float,
    'NAI_SECURITY_GEOIP_RELEASE': str,
    'NAI_SECURITY_GEOIP_SHA256': str,
    'NAI_SECURITY_FEED_TIMEOUT': float,
    'NAI_SECURITY_FEED_REFETCH_SECONDS': int,
    'NAI_SECURITY_CLOUDFLARE_API_TOKEN': str,
    'NAI_SECURITY_CLOUDFLARE_ZONE_ID': str,
    'NAI_SECURITY_CLOUDFLARE_ACCOUNT_ID': str,
    'NAI_SECURITY_CLOUDFLARE_TIMEOUT': float,
    'NAI_SECURITY_EDGE_BATCH': int,
    'NAI_SECURITY_TURNSTILE_SITE_KEY': str,
    'NAI_SECURITY_TURNSTILE_SECRET_KEY': str,
    'NAI_SECURITY_CHALLENGE_PASS_MINUTES': int,
    'NAI_SECURITY_CAPTCHA_PROVIDER': str,
    'NAI_SECURITY_CAPTCHA_TIMEOUT': float,
    'NAI_SECURITY_CAPTCHA_RETRIES': int,
    'NAI_SECURITY_CAPTCHA_HOSTNAMES': csv,
    'NAI_SECURITY_MX_TIMEOUT': float,
    'NAI_SECURITY_MX_CACHE_SECONDS': int,
    'NAI_SECURITY_PWNED_TIMEOUT': float,
    'NAI_SECURITY_RISK_SIGNALS': csv,
    'NAI_SECURITY_RISK_POINTS': json_object,
    'NAI_SECURITY_RISK_CAPTCHA_WINDOW_MINUTES': int,
    'NAI_SECURITY_RISK_REALERT_HOURS': int,
    'NAI_SECURITY_SWEEP_BATCH': int,
    'NAI_SECURITY_EXPIRY_BATCH': int,
    'NAI_SECURITY_EMAIL_VERIFIED_CHECK': str,
    'NAI_SECURITY_PROTECTED_ACCOUNT_CHECK': str,
    'NAI_SECURITY_ALERTS_PER_HOUR': int,
    'NAI_SECURITY_TELEGRAM_BOT_TOKEN': str,
    'NAI_SECURITY_TELEGRAM_CHAT_ID': str,
    'NAI_SECURITY_TELEGRAM_TIMEOUT': float,
    'NAI_SECURITY_LOG_CLEANUP_BATCH': int,
    'NAI_SECURITY_LOG_SEAL_CHUNK_SIZE': int,
    'NAI_SECURITY_LOG_SIGNING_KEY': str,
    'NAI_SECURITY_LOG_MLDSA_SEED': str,
    'NAI_SECURITY_CSP_REPORT_MAX_BYTES': int,
    'NAI_SECURITY_CSP_REPORTS_PER_POST': int,
    'NAI_SECURITY_CSP_REPORTS_PER_HOUR': int,
    'NAI_SECURITY_SECURITY_TXT': json_object,
}

# The points the built-in risk signals read: one missing would silently switch its signal off.
RISK_POINT_NAMES = ('blocked_domain', 'undeliverable_domain', 'verified_undeliverable', 'signup_burst',
                    'many_countries', 'suspicious_login', 'suspicious_login_cap', 'captcha_failures')  # fmt: skip
LIST = (list, tuple, set, frozenset)
SHAPES: dict[Callable, tuple[type, ...]] = {csv: LIST, int_csv: LIST, json_object: (dict,)}
ONE_ENTRY_STRINGS = ('NAI_SECURITY_APPROVED_PROXIES', 'NAI_SECURITY_CAPTCHA_HOSTNAMES')


def _refuse(problems: list[str]):
    from django.core.exceptions import ImproperlyConfigured

    return ImproperlyConfigured("nai-security settings: " + "; ".join(problems))


def from_environ(environ=os.environ) -> dict:
    """Every SPEC setting parsed from environ. Raises naming every missing or unparseable key, never a value."""
    absent = [name for name in SPEC if name not in environ]
    if absent:
        raise _refuse([f"missing {', '.join(absent)}"])
    values, bad = {}, []
    for name, parse in SPEC.items():
        try:
            values[name] = parse(environ[name])
        except (TypeError, ValueError):
            bad.append(f"{name} is not a valid {parse.__name__}")
    if bad:
        raise _refuse(bad)
    return values


def missing(source=None) -> list[str]:
    """SPEC names source (default: django.conf.settings) does not define."""
    from django.conf import settings

    source = settings if source is None else source
    return [name for name in SPEC if not hasattr(source, name)]


def validate(source=None) -> None:
    """Refuse to start without every SPEC setting, or with a structured one shaped so it would protect nothing."""
    from django.conf import settings

    source = settings if source is None else source
    absent = missing(source)
    problems = [f"missing {', '.join(absent)}"] if absent else []
    present = {name: getattr(source, name) for name in SPEC if name not in absent}
    for name, value in present.items():
        allowed = SHAPES.get(SPEC[name], (object,)) + ((str,) if name in ONE_ENTRY_STRINGS else ())
        if not isinstance(value, allowed):
            problems.append(f"{name} cannot be a {type(value).__name__}")
    points = present.get('NAI_SECURITY_RISK_POINTS')
    if isinstance(points, dict):
        lacking = [n for n in RISK_POINT_NAMES if type(points.get(n)) is not int]
        if lacking:
            problems.append(f"NAI_SECURITY_RISK_POINTS needs an integer for {', '.join(lacking)}")
    if problems:
        raise _refuse(problems)
