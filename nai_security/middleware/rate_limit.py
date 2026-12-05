import hashlib
import logging
import math
import time

from django.http import HttpResponse

from ..cache import cache, hit
from ..models import SecurityLog
from ..networks import ip_group
from ..paths import _normalize, exempt_path_matcher
from ..utils import get_client_ip, is_local_request
from .lookups import get_user_exemption, increment_block_count, is_ip_whitelisted

logger = logging.getLogger(__name__)

RATE_LIMIT_EXEMPTIONS = ('all', 'rate_limit')


def client_key(rule, request, ip_address: str) -> str:
    """Who the rule counts. A header key is hashed: API keys are secrets, cache keys are not."""
    if rule.key_by == 'user':
        user = getattr(request, 'user', None)
        if user is not None and user.is_authenticated:
            return f"u{user.pk}"
    elif rule.key_by == 'header' and rule.key_header:
        value = request.headers.get(rule.key_header, '')
        if value:
            return 'h' + hashlib.sha256(value.encode()).hexdigest()[:32]
    return ip_group(ip_address)


def retry_after(rule, key: str) -> int:
    """Seconds until key may retry; 0 while under the limit, and 0 when the cache is down,
    because a perimeter that 500s every request is worse than one that stops counting."""
    now = time.time()
    window = int(now // rule.period)
    base = f"sec_rl:{rule.pk}:{key}"
    count: float = hit(f"{base}:{window}", rule.period * 2 if rule.sliding else rule.period)
    if count and rule.sliding:
        count += (cache.get(f"{base}:{window - 1}") or 0) * (1 - (now % rule.period) / rule.period)
    if count <= rule.limit:
        return 0
    return max(1, math.ceil(rule.period - now % rule.period))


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
            if not self._is_exempt_request(request, ip_address):
                wait = retry_after(rule, client_key(rule, request, ip_address))
                if wait:
                    return self._deny(rule, request, ip_address, wait)

        return self._log_if_limited(request, self.get_response(request))

    def _matching_rule(self, request):
        from ..models import RateLimitRule

        rules = RateLimitRule.active_rules()
        if not rules:
            return None

        path = _normalize(request.path)
        for rule in rules:
            if rule.method in ('ALL', request.method) and (path == rule.prefix or path.startswith(rule.prefix + '/')):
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

    def _deny(self, rule, request, ip_address: str, wait: int):
        from ..models import RateLimitRule

        increment_block_count(RateLimitRule, rule.pk, f"sec_rl_blocks:{rule.pk}")
        self._log(request, ip_address)
        response = HttpResponse("Rate limit exceeded", status=429)
        response['Retry-After'] = str(wait)
        response['X-RateLimit-Limit'] = str(rule.limit)
        response['X-RateLimit-Remaining'] = '0'
        return response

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
