import logging

from django.core.cache import cache
from django.db import DatabaseError
from django.http import HttpResponse, HttpResponseForbidden
from django.utils import timezone

from ..models import SecurityLog, SecuritySettings
from ..paths import DEFAULT_EXEMPT_PATHS as _DEFAULT_EXEMPT_PATHS
from ..paths import exempt_path_matcher, is_dangerous_path
from ..services.auto_blocker import AutoBlocker
from ..signatures import scan_request
from ..utils import get_client_ip, get_country_from_ip, is_local_request
from .lookups import (
    get_user_exemption,
    is_ip_whitelisted,
    is_user_agent_blocked,
    validate_middleware_order,
)
from .rate_limit import RateLimitLoggingMiddleware  # noqa: F401  back-compat re-export

logger = logging.getLogger(__name__)

BLOCK_CACHE_TTL = 300
BLOCK_MISS_CACHE_TTL = 30  # a miss must expire fast: a new block was invisible for 5 min


class SecurityMiddleware:
    """
    Checks, in order: whitelisted IPs, whitelisted users, blocked IPs, blocked
    user agents, dangerous paths, blocked/allowed countries.

    MUST be placed AFTER django.contrib.auth.middleware.AuthenticationMiddleware
    in MIDDLEWARE settings. Raises ImproperlyConfigured on startup if misordered.
    """

    DEFAULT_EXEMPT_PATHS = _DEFAULT_EXEMPT_PATHS

    def __init__(self, get_response):
        self.get_response = get_response
        self._is_exempt = exempt_path_matcher(self.DEFAULT_EXEMPT_PATHS)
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

        if is_ip_whitelisted(ip_address):
            return self.get_response(request)

        user = request.user
        user_exemption = None
        if user.is_authenticated:
            user_exemption = get_user_exemption(user.pk)

        if user_exemption == 'all':
            return self.get_response(request)

        user_agent = request.META.get('HTTP_USER_AGENT', '')
        country_code = get_country_from_ip(ip_address)
        request.country_code = country_code

        if settings.ip_blocking_enabled and self._is_ip_blocked(ip_address) and user_exemption != 'ip_block':
            self._log_block(ip_address, 'IP_BLOCK', request, country_code, user_agent)
            return HttpResponseForbidden("Access denied")

        if settings.user_agent_blocking_enabled and is_user_agent_blocked(user_agent):
            self._log_block(ip_address, 'USER_AGENT_BLOCK', request, country_code, user_agent)
            return HttpResponseForbidden("Access denied")

        if settings.path_blocking_enabled and is_dangerous_path(request.path):
            self._log_block(ip_address, 'PATH_BLOCK', request, country_code, user_agent)
            # Only a request nobody's page triggered: an <img src="/.env"> elsewhere must not block its viewers.
            typed = request.headers.get('Sec-Fetch-Site', 'none') == 'none'
            if settings.auto_block_path_probe and not user_exemption and typed:
                AutoBlocker.block_ip(ip_address, f"Leak-path probe: {request.path[:200]}")
            return HttpResponseForbidden("Access denied")

        if settings.signature_detection_enabled:
            rule_id = scan_request(request)
            if rule_id:
                self._log_block(
                    ip_address,
                    'SIGNATURE_MATCH',
                    request,
                    country_code,
                    user_agent,
                    details=rule_id,
                )
                if settings.signature_blocking_enabled:
                    return HttpResponseForbidden("Access denied")

        if user_exemption != 'geo_block':
            if settings.country_whitelist_mode:
                # Fail CLOSED: an unresolvable country is not an allowed country.
                # Failing open let anyone in by making the database unreadable.
                if not country_code or not self._is_country_allowed(country_code):
                    self._log_block(ip_address, 'COUNTRY_WHITELIST_BLOCK', request, country_code, user_agent)
                    return HttpResponseForbidden("Access denied from your region")
            elif settings.country_blocking_enabled:
                # Fail CLOSED once a block exists: an unresolvable country cannot be
                # checked against it, so deleting the .mmdb used to lift every block.
                blocked = self._is_country_blocked(country_code) if country_code else self._any_country_blocked()
                if blocked:
                    self._log_block(ip_address, 'COUNTRY_BLOCK', request, country_code, user_agent)
                    return HttpResponseForbidden("Access denied from your region")

        return self.get_response(request)

    def _is_ip_blocked(self, ip_address: str) -> bool:
        cache_key = f"sec_blocked_ip:{ip_address}"
        cached = cache.get(cache_key)
        if cached is not None:
            return cached

        from ..models import BlockedIP

        blocked = BlockedIP.objects.filter(ip_address=ip_address, is_active=True).first()
        if blocked is None:
            cache.set(cache_key, False, BLOCK_MISS_CACHE_TTL)
            return False

        if blocked.expires_at and timezone.now() > blocked.expires_at:
            cache.set(cache_key, False, BLOCK_MISS_CACHE_TTL)
            return False

        # A cache HIT returns the verdict without re-reading expires_at, so the entry
        # must not outlive the block it caches.
        ttl = BLOCK_CACHE_TTL
        if blocked.expires_at:
            ttl = min(ttl, int((blocked.expires_at - timezone.now()).total_seconds()))
        if ttl > 0:
            cache.set(cache_key, True, ttl)
        return True

    def _is_country_blocked(self, country_code: str) -> bool:
        cache_key = f"sec_blocked_country:{country_code}"
        cached = cache.get(cache_key)
        if cached is not None:
            return cached

        from ..models import BlockedCountry

        result = BlockedCountry.objects.filter(code=country_code, is_active=True).exists()
        cache.set(cache_key, result, 300)
        return result

    def _any_country_blocked(self) -> bool:
        cache_key = "sec_blocked_country:__any__"
        cached = cache.get(cache_key)
        if cached is not None:
            return cached

        from ..models import BlockedCountry

        result = BlockedCountry.objects.filter(is_active=True).exists()
        cache.set(cache_key, result, 300)
        return result

    def _is_country_allowed(self, country_code: str) -> bool:
        from ..models import AllowedCountry

        return AllowedCountry.is_country_allowed(country_code)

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
