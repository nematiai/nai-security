import logging

from django.db import DatabaseError
from django.http import HttpResponse

from ..cache import cache
from ..models import SecurityLog, SecuritySettings
from ..paths import exempt_path_matcher
from ..rotating import observe
from ..utils import get_client_ip, get_country_from_ip, is_local_request
from .checks import HOSTILE, escalate_reader, note_reader, screen
from .ip_blocks import ip_block_response
from .lookups import get_user_exemption, is_ip_whitelisted, validate_middleware_order
from .origin import origin_refusal
from .rate_limit import RateLimitLoggingMiddleware  # noqa: F401  back-compat re-export

logger = logging.getLogger(__name__)


class SecurityMiddleware:
    """
    Checks, in order: middleware.origin (came through Cloudflare, private pages), whitelisted IPs,
    whitelisted users, blocked IPs, then middleware.checks.screen
    (honeypot, crawler claims, scraper tools, user agents, dangerous paths, signatures, scraper holds,
    countries).

    MUST be placed AFTER django.contrib.auth.middleware.AuthenticationMiddleware
    in MIDDLEWARE settings. Raises ImproperlyConfigured on startup if misordered.
    """

    def __init__(self, get_response):
        self.get_response = get_response
        self._is_exempt = exempt_path_matcher()
        validate_middleware_order(type(self))

    def __call__(self, request):
        # Exempt paths skip the database on purpose: a health probe must still
        # answer when the database it reports on is unreachable.
        if self._is_exempt(request.path):
            return self.get_response(request)

        ip_address = get_client_ip(request)

        if is_local_request(request):
            return self.get_response(request)

        # A perimeter that cannot read its own configuration must not wave
        # traffic through: 503 says "dependency down", not "bug in the app".
        try:
            settings = SecuritySettings.get_settings()
        except DatabaseError:
            logger.exception("SECURITY_SETTINGS_UNAVAILABLE: %s", request.path)
            return HttpResponse("Service unavailable", status=503)

        refusal = origin_refusal(request, settings, lambda action: self._log_origin(request, ip_address, action))
        if refusal is not None:
            return self._observed(request, refusal, ip_address, settings)

        if is_ip_whitelisted(ip_address):
            return self.get_response(request)

        user = request.user
        exemption = get_user_exemption(user.pk) if user.is_authenticated else None
        if exemption == 'all':
            return self.get_response(request)

        response = self._screen(request, settings, ip_address, exemption) or self.get_response(request)
        return self._observed(request, response, ip_address, settings)

    @staticmethod
    def _observed(request, response, ip_address, settings):
        if response is not None and settings.rotating_probe_ips:
            observe(request, response, ip_address, settings)
        return response

    def _screen(self, request, settings, ip_address, exemption):
        user_agent = request.META.get('HTTP_USER_AGENT', '')
        country_code = get_country_from_ip(ip_address)
        request.country_code = country_code

        def log(action, details=''):
            self._log_block(ip_address, action, request, country_code, user_agent, details=details)
            if action in HOSTILE:
                request.nai_security_flag = action
                if settings.agentic_detection_enabled:
                    escalate_reader(request, settings, ip_address, exemption, action, log)

        if settings.ip_blocking_enabled and exemption != 'ip_block':
            response = ip_block_response(cache, settings, request, ip_address)
            if response is not None:
                log('IP_BLOCK')
                return response

        refusal = screen(request, settings, ip_address, exemption, log)
        if refusal is None and settings.agentic_detection_enabled:
            note_reader(ip_address, user_agent)
        return refusal

    def _log_origin(self, request, ip_address, action):
        user_agent = request.META.get('HTTP_USER_AGENT', '')
        self._log_block(ip_address, action, request, get_country_from_ip(ip_address), user_agent)

    def _log_block(self, ip_address, action, request, country_code, user_agent, details=''):
        SecurityLog.log_event(
            ip_address=ip_address,
            action=action,
            path=request.path,
            method=request.method,
            country_code=country_code or '',
            user_agent=user_agent,
            details=details,
        )
        logger.warning("%s: %s (%s) - %s", action, ip_address, country_code, request.path)
