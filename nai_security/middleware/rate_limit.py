import logging
import time

from django.core.cache import cache
from django.http import HttpResponse

from ..models import SecurityLog
from ..paths import _normalize, exempt_path_matcher
from ..utils import get_client_ip, is_local_request
from .lookups import get_user_exemption, increment_block_count, is_ip_whitelisted

logger = logging.getLogger(__name__)

RATE_LIMIT_EXEMPTIONS = ('all', 'rate_limit')


def _over_limit(rule, ip_address: str) -> bool:
    pk, _, _, limit, period = rule
    # Fixed window, cache-only: a burst straddling the boundary can see up to 2x the
    # limit. The same trade django-ratelimit makes, and the reason this costs no query.
    cache_key = f"sec_rl:{pk}:{ip_address}:{int(time.time() // period)}"
    try:
        count = cache.incr(cache_key)
    except ValueError:
        cache.set(cache_key, 1, period)
        return False
    return count > limit


class RateLimitLoggingMiddleware:
    """
    Enforces the admin's RateLimitRule rows and logs rate limit events.

    RateLimitRule is a path-prefix limit checked here, before the view runs.
    django-ratelimit keeps its per-view decorators: a request denied here never
    reaches them, so exactly one of the two counts any given request.
    Respects 'rate_limit' and 'all' user exemptions from WhitelistedUser.

    MUST be placed AFTER django.contrib.auth.middleware.AuthenticationMiddleware.
    """

    def __init__(self, get_response):
        self.get_response = get_response
        self._is_exempt = exempt_path_matcher()

    def __call__(self, request):
        rule = self._matching_rule(request)
        if rule is not None:
            ip_address = get_client_ip(request)
            if not self._is_exempt_request(request, ip_address) and _over_limit(rule, ip_address):
                return self._deny(rule, request, ip_address)

        return self._log_if_limited(request, self.get_response(request))

    def _matching_rule(self, request):
        from ..models import RateLimitRule

        rules = RateLimitRule.active_rules()
        if not rules:
            return None

        path = _normalize(request.path)
        for rule in rules:
            prefix, method = rule[1], rule[2]
            if method in ('ALL', request.method) and (path == prefix or path.startswith(prefix + '/')):
                return rule
        return None

    def _is_exempt_request(self, request, ip_address: str) -> bool:
        if self._is_exempt(request.path) or is_local_request(request):
            return True
        if is_ip_whitelisted(ip_address):
            return True
        user = getattr(request, 'user', None)
        if user is None or not user.is_authenticated:
            return False
        return get_user_exemption(user.pk) in RATE_LIMIT_EXEMPTIONS

    def _deny(self, rule, request, ip_address: str):
        from ..models import RateLimitRule

        increment_block_count(RateLimitRule, rule[0], f"sec_rl_blocks:{rule[0]}")
        self._log(request, ip_address)
        return HttpResponse("Rate limit exceeded", status=429)

    def _log_if_limited(self, request, response):
        if not getattr(request, 'limited', False):
            return response

        user = getattr(request, 'user', None)
        if user and user.is_authenticated:
            from ..models import WhitelistedUser

            if WhitelistedUser.is_whitelisted(user, check_type='rate_limit'):
                return response

        self._log(request, get_client_ip(request))
        return response

    def _log(self, request, ip_address: str):
        SecurityLog.log_event(
            ip_address=ip_address,
            action='RATE_LIMIT',
            path=request.path,
            method=request.method,
            country_code=getattr(request, 'country_code', '') or '',
            user_agent=request.META.get('HTTP_USER_AGENT', ''),
        )
        logger.warning("RATE_LIMIT: %s - %s", ip_address, request.path)
