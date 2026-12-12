"""Probing spread over many IPs, a few requests each, as agents behind rotating residential proxies do.
Every per-IP limit stays quiet, so this counts distinct probing IPs per window and alerts once."""

import logging
import re
import time

from .alerts import send_alert
from .cache import cache, distinct, hit, key_digest
from .models import SecurityLog
from .networks import ip_group

logger = logging.getLogger(__name__)

SENSITIVE = re.compile(r"/(?:wp-)?(?:login|admin)|/(?:signin|api/auth|account|checkout|upload)", re.IGNORECASE)
MAX_PROBES_PER_SOURCE = 10
MIN_PROBE_SHARE = 0.5


def observe(request, response, ip_address: str, settings) -> None:
    """A probe is a request nai-security refused as hostile, or a sensitive path answered 400 or above."""
    if request.headers.get('Sec-Fetch-Site') in ('cross-site', 'same-site'):
        return
    flagged = getattr(request, 'nai_security_flag', None)
    if not flagged and not SENSITIVE.search(request.path):
        return
    window = settings.rotating_probe_window_minutes * 60
    scope = f"sec_rot:{int(time.time() // window)}"
    if not flagged and response.status_code < 400:
        hit(f"{scope}:ok", window)
        return
    sources = distinct(f"{scope}:src", key_digest(ip_group(ip_address)), window)
    probes = hit(f"{scope}:probe", window)
    accepted = cache.get(f"{scope}:ok") or 0
    if sources < settings.rotating_probe_ips or not sources or not probes:
        return
    if probes / sources > MAX_PROBES_PER_SOURCE or probes / (probes + accepted) < MIN_PROBE_SHARE:
        return
    if cache.add(f"{scope}:alerted", 1, window):
        _alert(request, ip_address, settings, sources, probes)


def _alert(request, ip_address, settings, sources, probes):
    details = f"{sources} IPs sent {probes} probes in {settings.rotating_probe_window_minutes} min"
    SecurityLog.log_event(ip_address=ip_address, action='ROTATING_PROBE', path=request.path, details=details)
    logger.warning("ROTATING_PROBE: %s", details)
    send_alert("Probing from rotating IPs", f"{details}; latest {ip_address} on {request.path[:200]}", always=True)
