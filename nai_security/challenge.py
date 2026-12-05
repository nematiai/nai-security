"""Cloudflare Turnstile in place of a 403 for auto-blocked visitors: a person on a shared or
reassigned address gets through, a bot does not. The pass is a signed cookie bound to the
visitor's IP group, so it cannot be carried to another address."""

import logging

import requests
from django.conf import settings
from django.core import signing
from django.http import HttpResponse, HttpResponseRedirect
from django.utils.html import format_html
from django.utils.http import escape_leading_slashes

from .models import SecurityLog
from .networks import ip_group

logger = logging.getLogger(__name__)

SITEVERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify'
COOKIE = 'nai_challenge'
SALT = 'nai_security.challenge'
PAGE = (
    '<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">'
    '<title>One moment</title><script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer>'
    '</script></head><body><form method="post"><input type="hidden" name="nai_challenge" value="1">'
    '<div class="cf-turnstile" data-sitekey="{}"></div><button type="submit">Continue</button></form></body></html>'
)


def _keys() -> tuple[str, str]:
    site = getattr(settings, 'NAI_SECURITY_TURNSTILE_SITE_KEY', '')
    return site, getattr(settings, 'NAI_SECURITY_TURNSTILE_SECRET_KEY', '')


def configured() -> bool:
    return all(_keys())


def _max_age() -> int:
    return int(getattr(settings, 'NAI_SECURITY_CHALLENGE_PASS_MINUTES', 60)) * 60


def has_pass(request, ip_address: str) -> bool:
    try:
        return signing.loads(request.COOKIES.get(COOKIE, ''), salt=SALT, max_age=_max_age()) == ip_group(ip_address)
    except signing.BadSignature:
        return False


def verify(token: str, ip_address: str) -> bool:
    try:
        response = requests.post(
            SITEVERIFY_URL, data={'secret': _keys()[1], 'response': token, 'remoteip': ip_address}, timeout=10
        )
        return response.json().get('success') is True
    except (requests.RequestException, ValueError, AttributeError):
        logger.warning("Turnstile siteverify unreachable; challenge not passed")
        return False


def challenge(request, ip_address: str):
    """None once the visitor holds a pass; else the challenge page, or the pass for a solved one."""
    if has_pass(request, ip_address):
        return None
    if request.method == 'POST' and request.POST.get('nai_challenge'):
        token = request.POST.get('cf-turnstile-response', '')
        if token and verify(token[:2048], ip_address):
            SecurityLog.log_event(ip_address=ip_address, action='CHALLENGE_PASSED', path=request.path)
            response = HttpResponseRedirect(escape_leading_slashes(request.get_full_path()))
            response.status_code = 303
            response.set_cookie(
                COOKIE,
                signing.dumps(ip_group(ip_address), salt=SALT),
                max_age=_max_age(),
                secure=request.is_secure(),
                httponly=True,
                samesite='Lax',
            )
            return response
    if request.method not in ('GET', 'HEAD', 'POST'):
        return HttpResponse("Access denied", status=403)
    response = HttpResponse(format_html(PAGE, _keys()[0]), status=403)
    response['Cache-Control'] = 'no-store'
    return response
