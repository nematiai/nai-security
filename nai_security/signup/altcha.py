"""ALTCHA, a self-hosted proof-of-work CAPTCHA (nai-security[altcha]). The host's page renders the widget, which
fetches a puzzle from the altcha_challenge view and sends the solved payload; nothing leaves this server."""

import datetime
import logging
import time

from django.core.cache import cache
from django.utils import timezone
from django.utils.crypto import salted_hmac

from ..models import SecuritySettings
from .captcha import CaptchaResult

logger = logging.getLogger(__name__)
ALGORITHM = 'PBKDF2/SHA-256'
USED = 'sec_altcha_used:{}'


def _secret() -> str:
    return salted_hmac('nai_security.altcha', 'challenge').hexdigest()


def new_challenge() -> dict:
    from altcha import create_challenge

    row = SecuritySettings.get_settings()
    expires = timezone.now() + datetime.timedelta(minutes=row.altcha_expire_minutes)
    return create_challenge(algorithm=ALGORITHM, cost=row.altcha_cost, expires_at=expires, hmac_secret=_secret()).to_dict()


class AltchaProvider:
    """The library checks signature, solution and expiry; each solved puzzle is then accepted once, because the
    library alone accepts it again until it expires. A cache outage is an outage: it follows captcha_fail_open."""

    def verify(self, token: str, ip: str | None) -> CaptchaResult:
        from altcha import Payload, verify_solution

        try:
            payload = Payload.from_base64(token)
        except (ValueError, KeyError, TypeError, AttributeError):
            return CaptchaResult(False, ('invalid-input-response',))
        result = verify_solution(payload, _secret())
        if not result.verified:
            return CaptchaResult(False, ('expired',) if result.expired else ('invalid-input-response',))
        expires_at = payload.challenge.parameters.to_dict().get('expiresAt') or time.time()
        ttl = max(1, int(expires_at - time.time()) + 1)
        try:
            first = cache.add(USED.format(payload.challenge.signature), 1, timeout=ttl)
        except Exception:
            logger.warning("ALTCHA replay check failed: cache unavailable", exc_info=True)
            return CaptchaResult(False, ('unavailable',), unavailable=True)
        return CaptchaResult(True) if first else CaptchaResult(False, ('timeout-or-duplicate',))
