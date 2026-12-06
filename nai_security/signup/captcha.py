"""Server-side CAPTCHA verification. The library never renders a widget: the host's clients do and send
the token here. Secrets live in Django settings, never the database, and the token is never logged."""

import dataclasses
import logging
import uuid

import requests
from django.conf import settings
from django.utils.module_loading import import_string

from ..models import SecuritySettings
from .velocity import VelocityDecision, _log_signup

logger = logging.getLogger(__name__)

SITEVERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify'
MAX_TOKEN = 2048
OUR_ERRORS = frozenset({'missing-input-secret', 'invalid-input-secret', 'bad-request'})


@dataclasses.dataclass(frozen=True)
class CaptchaResult:
    """unavailable: the provider could not answer (follows captcha_fail_open). misconfigured: our secret,
    request or provider is wrong, so the token was never judged; always fails closed."""

    success: bool
    error_codes: tuple[str, ...] = ()
    unavailable: bool = False
    misconfigured: bool = False


def _misconfigured(*codes: str) -> CaptchaResult:
    logger.error("CAPTCHA misconfigured (%s): check the secret and provider settings; failing closed", ','.join(codes))
    return CaptchaResult(False, codes, misconfigured=True)


class TurnstileProvider:
    """Cloudflare Turnstile siteverify. Outages (network, 5xx, internal-error, bad body) are retried with one
    idempotency_key, so a retry is never refused as a duplicate; a 4xx is our request's fault and is not."""

    def verify(self, token: str, ip: str | None) -> CaptchaResult:
        secret = settings.NAI_SECURITY_TURNSTILE_SECRET_KEY
        if not secret:
            return _misconfigured('missing-input-secret')
        data = {'secret': secret, 'response': token, 'idempotency_key': str(uuid.uuid4())}
        if ip:
            data['remoteip'] = ip
        timeout = float(settings.NAI_SECURITY_CAPTCHA_TIMEOUT)
        for _ in range(1 + int(settings.NAI_SECURITY_CAPTCHA_RETRIES)):
            try:
                response = requests.post(SITEVERIFY_URL, data=data, timeout=timeout)
            except requests.RequestException:
                continue
            if 400 <= response.status_code < 500:
                return _misconfigured(f'http-{response.status_code}')
            try:
                body = response.json() if response.status_code < 500 else None
            except ValueError:
                body = None
            if not isinstance(body, dict) or 'internal-error' in (body.get('error-codes') or ()):
                continue
            return _judge(body)
        return CaptchaResult(False, ('unavailable',), unavailable=True)


def _hostnames() -> set[str]:
    value = settings.NAI_SECURITY_CAPTCHA_HOSTNAMES
    return {host for host in ([value] if isinstance(value, str) else value) if host}


def _judge(body: dict) -> CaptchaResult:
    if body.get('success') is True:
        hostnames = _hostnames()
        if hostnames and body.get('hostname') not in hostnames:
            return CaptchaResult(False, ('hostname-mismatch',))
        return CaptchaResult(True)
    codes = tuple(str(c) for c in body.get('error-codes') or ()) or ('invalid-input-response',)
    return _misconfigured(*codes) if set(codes) & OUR_ERRORS else CaptchaResult(False, codes)


PROVIDERS = {'turnstile': TurnstileProvider, 'altcha': 'nai_security.signup.altcha.AltchaProvider'}


def _provider():
    provider = PROVIDERS.get(settings.NAI_SECURITY_CAPTCHA_PROVIDER, settings.NAI_SECURITY_CAPTCHA_PROVIDER)
    return (import_string(provider) if isinstance(provider, str) else provider)()


def verify_captcha(token: str, ip: str | None = None) -> CaptchaResult:
    """A visitor's failure is logged as CAPTCHA_FAIL (counts toward the IP auto-blocker); a provider outage
    follows captcha_fail_open; our own misconfiguration (secret, request, provider) fails closed, blames no one."""
    token = (token or '').strip()
    if not token:
        result = CaptchaResult(False, ('missing-input-response',))
    elif len(token) > MAX_TOKEN:
        result = CaptchaResult(False, ('invalid-input-response',))
    else:
        try:
            result = _provider().verify(token, ip)
        except Exception:
            logger.exception("CAPTCHA provider failed to load or raised; failing closed")
            result = CaptchaResult(False, ('provider-error',), misconfigured=True)
    if result.misconfigured:
        return CaptchaResult(False, result.error_codes, misconfigured=True)
    if result.unavailable:
        fail_open = SecuritySettings.get_settings().captcha_fail_open
        logger.warning("CAPTCHA unavailable (%s), fail_open=%s", ','.join(result.error_codes), fail_open)
        return CaptchaResult(fail_open, result.error_codes, unavailable=True)
    if not result.success:
        _log_signup(ip, 'CAPTCHA_FAIL', f"CAPTCHA failed: {','.join(result.error_codes)}"[:500])
    return result


def captcha_required(decision: VelocityDecision | None = None) -> bool:
    """Whether the host should demand a CAPTCHA for this signup, given the velocity decision if any."""
    row = SecuritySettings.get_settings()
    return row.captcha_enabled and (row.captcha_mode == 'always' or decision == VelocityDecision.CAPTCHA)
