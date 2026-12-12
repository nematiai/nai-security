"""Proof that a request came through our own Cloudflare zone. Cloudflare's IP ranges are shared by every customer, so
they prove nothing; a secret header that a Transform Rule sets on our zone does. The secret is derived from
SECRET_KEY, so each install has its own and there is nothing more to store."""

from django.conf import settings
from django.utils.crypto import constant_time_compare, salted_hmac

HEADER = 'X-Origin-Secret'


def origin_secret(key: str | None = None) -> str:
    return salted_hmac('nai_security.origin', 'cloudflare', secret=key, algorithm='sha256').hexdigest()


def came_through_cloudflare(request) -> bool:
    sent = request.headers.get(HEADER, '')
    keys = (settings.SECRET_KEY, *settings.SECRET_KEY_FALLBACKS)
    return any(constant_time_compare(sent, origin_secret(key)) for key in keys)
