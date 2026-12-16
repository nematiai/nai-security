"""SecurityMiddleware's checks after the IP block, in order. Each logs through log(action, details)
and returns a refusal, or None to let the request through."""

from django.http import HttpResponseForbidden

from ..agentic import PAGE_RULES, agentic_fingerprint, is_page_reader
from ..cache import cache
from ..honeypot import check_honeypot
from ..networks import ip_group
from ..paths import is_dangerous_path
from ..services.auto_blocker import AutoBlocker
from ..signatures import scan_request
from .countries import any_country_blocked, is_country_allowed, is_country_blocked
from .guards import fake_crawler, hosting_network
from .lookups import is_user_agent_blocked
from .scrapers import on_paths, scraper_hold, scraper_tool

# Refusals that mean hostile traffic: they escalate an AI page reader's IP and count as rotating probes.
HOSTILE = frozenset({'USER_AGENT_BLOCK', 'PATH_BLOCK', 'SIGNATURE_MATCH', 'AGENTIC_ATTACK'})
READER_SECONDS = 3600


def typed(request) -> bool:
    """Only a request nobody's page triggered: an <img src="/.env"> elsewhere must not block its viewers."""
    return request.headers.get('Sec-Fetch-Site', 'none') == 'none'


def screen(request, settings, ip_address, exemption, log):
    trap = None if exemption else check_honeypot(request, settings, ip_address)
    if trap is not None:
        return trap

    rule = agentic_fingerprint(request) if settings.agentic_detection_enabled else None
    if rule:
        return agent_refusal(request, settings, ip_address, exemption, log, rule)

    user_agent = request.META.get('HTTP_USER_AGENT', '')
    denied = (
        fake_crawler(settings, ip_address, user_agent)
        or hosting_network(settings, request, ip_address)
        or scraper_tool(settings, request, user_agent)
    )
    if denied:
        log(denied[0], denied[1])
        return HttpResponseForbidden("Access denied")

    if settings.user_agent_blocking_enabled and is_user_agent_blocked(user_agent):
        log('USER_AGENT_BLOCK')
        return HttpResponseForbidden("Access denied")

    if settings.path_blocking_enabled and is_dangerous_path(request.path):
        log('PATH_BLOCK')
        if settings.auto_block_path_probe and not exemption and typed(request):
            AutoBlocker.block_ip(ip_address, f"Leak-path probe: {request.path[:200]}")
        return HttpResponseForbidden("Access denied")

    if settings.signature_detection_enabled and not on_paths(settings.signature_exempt_paths, request.path):
        rule_id = scan_request(request)
        if rule_id:
            log('SIGNATURE_MATCH', rule_id)
            if settings.signature_blocking_enabled:
                return HttpResponseForbidden("Access denied")

    held = scraper_hold(request, settings, ip_address, user_agent, exemption, log)
    if held is not None:
        return held

    return None if exemption == 'geo_block' else country_refusal(settings, request.country_code, log)


def country_refusal(settings, country_code, log):
    if settings.country_whitelist_mode:
        # Fail CLOSED: an unresolvable country is not an allowed country.
        if not country_code or not is_country_allowed(country_code):
            log('COUNTRY_WHITELIST_BLOCK')
            return HttpResponseForbidden("Access denied from your region")
    elif settings.country_blocking_enabled:
        # Fail CLOSED once a block exists: deleting the .mmdb used to lift every block.
        blocked = is_country_blocked(country_code) if country_code else any_country_blocked()
        if blocked:
            log('COUNTRY_BLOCK')
            return HttpResponseForbidden("Access denied from your region")
    return None


def agent_refusal(request, settings, ip_address, exemption, log, rule):
    if rule in PAGE_RULES and not typed(request):
        log('AGENTIC_CROSS_SITE', rule)
    else:
        log('AGENTIC_ATTACK', rule)
        if settings.agentic_auto_block and not exemption:
            AutoBlocker.block_ip(ip_address, f"AI attack agent: {rule}")
    return HttpResponseForbidden("Access denied")


def note_reader(ip_address: str, user_agent: str) -> None:
    """Remember for an hour that this IP read the site through an AI coding assistant."""
    if is_page_reader(user_agent):
        cache.add(f"sec_agent_reader:{ip_group(ip_address)}", 1, READER_SECONDS)


def escalate_reader(request, settings, ip_address, exemption, action, log) -> None:
    """A page reader followed by hostile traffic from the same IP is an agent attacking the site."""
    if action == 'AGENTIC_ATTACK' or action not in HOSTILE or not typed(request):
        return
    if action == 'SIGNATURE_MATCH' and not settings.signature_blocking_enabled:
        return
    key = f"sec_agent_reader:{ip_group(ip_address)}"
    if not cache.get(key) or not cache.add(f"{key}:escalated", 1, READER_SECONDS):
        return
    log('AGENTIC_ATTACK', f"reader then {action}")
    if settings.agentic_auto_block and not exemption:
        AutoBlocker.block_ip(ip_address, f"AI agent: page reader then {action}")
