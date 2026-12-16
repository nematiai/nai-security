"""Scrapers on pages: HTTP tools, cloud-hosting networks and page floods. Paths in scraper_exempt_paths
(API, webhooks, mobile app) are never judged, because servers and apps call them with these same tools."""

import math
import re
import time

from django.http import HttpResponse, HttpResponseForbidden

from .. import challenge
from ..asn import get_asn, is_hosting_ip
from ..cache import hit
from ..honeypot import prefixes
from ..networks import crawler_for_ip, ip_group
from ..paths import _normalize, under

# HTTP libraries, command-line tools, headless browsers and site copiers. Anchored where the tool's
# user agent starts with its name, so "ruby" never matches inside a browser's string.
TOOLS = re.compile(
    r"^(?:python-requests|python-urllib|python-httpx|python/|go-http-client|curl/|wget/|libcurl|pycurl|okhttp"
    r"|apache-httpclient|java/|java-http-client|jakarta commons|node-fetch|node$|undici|axios/|got \("
    r"|guzzlehttp|ruby|faraday|restsharp|mechanize|lwp::|libwww-perl|httpie/|postmanruntime/|insomnia/"
    r"|dart/|scrapy/|colly|aria2/)"
    r"|headlesschrome|phantomjs|httrack|sitesucker|webcopier|offline explorer|webzip|teleport ?pro"
    r"|windowspowershell",
    re.IGNORECASE,
)
# Link previews and uptime monitors that run on cloud networks and publish no ranges. A scraper can claim
# one of these names; the page-flood limit still counts it.
PASS_ON_HOSTING = re.compile(
    r"slackbot|slack-imgproxy|discordbot|telegrambot|whatsapp|facebookexternalhit|twitterbot|linkedinbot"
    r"|skypeuripreview|microsoftpreview|pinterestbot|redditbot|mastodon|cardyb|embedly|iframely"
    r"|uptimerobot|pingdom|betteruptime|better stack|statuscake|site24x7|hetrixtools|updown\.io|freshping",
    re.IGNORECASE,
)
WINDOW = 60


def on_paths(lines: str, path: str) -> bool:
    """path is under one of the prefixes listed one per line."""
    path = _normalize(path)
    return any(under(path, prefix) for prefix in prefixes(lines))


def machine_path(row, path: str) -> bool:
    return on_paths(row.scraper_exempt_paths, path)


def scraper_tool(row, request, user_agent: str):
    """(action, details) for a tool's user agent, or none at all, on a page; None to pass."""
    if not row.block_scraper_tools or machine_path(row, request.path):
        return None
    if not user_agent.strip():
        return 'SCRAPER_BLOCK', "No user agent"
    match = TOOLS.search(user_agent)
    return ('SCRAPER_BLOCK', match.group(0)) if match else None


def scraper_hold(request, row, ip_address: str, user_agent: str, exemption, log):
    """A challenge, a 403 or a 429 for cloud traffic and page floods on pages; None to pass.
    A Turnstile pass, a verified crawler and an exempt path are never held."""
    if not (row.block_hosting_pages or row.page_views_per_minute) or machine_path(row, request.path):
        return None
    if crawler_for_ip(ip_address) or (challenge.configured() and challenge.has_pass(request, ip_address)):
        return None
    signed_in = getattr(request, 'user', None) is not None and request.user.is_authenticated
    hosting = row.block_hosting_pages and not signed_in and not PASS_ON_HOSTING.search(user_agent)
    if hosting and is_hosting_ip(ip_address):
        log('HOSTING_BLOCK', f"AS{get_asn(ip_address)}")
        return _held(request, ip_address, HttpResponseForbidden("Access denied"))
    wait = _flood_wait(row, ip_address, exemption, log)
    return _held(request, ip_address, _too_many(wait)) if wait else None


def _flood_wait(row, ip_address: str, exemption, log) -> int:
    """Seconds left in the window once the address is over the limit; 0 under it, off, or cache down."""
    limit = row.page_views_per_minute
    if not limit or exemption == 'rate_limit':
        return 0
    now = time.time()
    count = hit(f"sec_pages:{ip_group(ip_address)}:{int(now // WINDOW)}", WINDOW * 2)
    if count <= limit:
        return 0
    if count == limit + 1:
        log('PAGE_FLOOD', f"Over {limit} pages a minute")
    return max(1, math.ceil(WINDOW - now % WINDOW))


def _too_many(wait: int) -> HttpResponse:
    response = HttpResponse("Too many requests", status=429)
    response['Retry-After'] = str(wait)
    return response


def _held(request, ip_address: str, refusal: HttpResponse) -> HttpResponse:
    return challenge.challenge(request, ip_address) if challenge.configured() else refusal
