"""Security alerts by email and Telegram, capped per hour so an attack cannot flood the channel."""

import logging
import time

import requests
from django.conf import settings
from django.core.mail import send_mail

from .cache import hit
from .windows import window_key

logger = logging.getLogger(__name__)

TELEGRAM_URL = "https://api.telegram.org/bot{token}/sendMessage"
CAP_NOTICE = (
    "Alert cap of {cap}/hour reached; further alerts this hour are dropped. See Security Logs and Automated Actions."
)


def channels(row) -> list[str]:
    """The channels an alert can actually reach: an address to mail, or a fully set-up Telegram bot."""
    found = ['email'] if row.notification_email else []
    telegram = (settings.NAI_SECURITY_TELEGRAM_BOT_TOKEN, settings.NAI_SECURITY_TELEGRAM_CHAT_ID)
    if row.telegram_notifications and all(telegram):
        found.append('telegram')
    return found


def send_alert(subject: str, message: str, *, always: bool = False, critical: bool = False) -> None:
    """Queue on Celery, else send inline; never raises. always=True ignores notify_on_auto_block (account
    actions are never silent); critical=True also skips the hourly cap, for alerts bounded by construction."""
    from .models import SecuritySettings

    try:
        row = SecuritySettings.get_settings()
        if not (always or critical or row.notify_on_auto_block):
            return
        if not channels(row):
            logger.warning("ALERT_DROPPED (no notification channel configured): %s", subject)
            return
        if not critical:
            cap = int(settings.NAI_SECURITY_ALERTS_PER_HOUR)
            count = hit(window_key('sec_alerts', 3600, time.time()), 3600)
            if count > cap:
                logger.warning("ALERT_DROPPED (over %s/hour): %s", cap, subject)
                if count != cap + 1:
                    return
                subject, message = "Alert cap reached", CAP_NOTICE.format(cap=cap)
        _dispatch(subject, message)
    except Exception:
        logger.exception("Security alert failed: %s", subject)


def _dispatch(subject: str, message: str) -> None:
    from .tasks import send_security_alert

    queue = getattr(send_security_alert, 'delay', None)
    if queue is not None:
        try:
            queue(subject, message)
            return
        except Exception:  # noqa: BLE001 — a broker outage must not cost the alert
            logger.warning("Alert queue unavailable, sending inline: %s", subject)
    deliver(subject, message)


def deliver(subject: str, message: str) -> list[str]:
    """Send to every configured channel; return the ones that worked."""
    from .models import SecuritySettings

    row = SecuritySettings.get_settings()
    reachable, sent = channels(row), []
    if 'email' in reachable:
        try:
            send_mail(f"[nai-security] {subject}", message, None, [row.notification_email])
            sent.append('email')
        except Exception:
            logger.exception("Security alert email failed")
    if 'telegram' in reachable:
        try:
            response = requests.post(
                TELEGRAM_URL.format(token=settings.NAI_SECURITY_TELEGRAM_BOT_TOKEN),
                json={'chat_id': settings.NAI_SECURITY_TELEGRAM_CHAT_ID, 'text': f"{subject}\n{message}"[:4096]},
                timeout=float(settings.NAI_SECURITY_TELEGRAM_TIMEOUT),
            )
            response.raise_for_status()
            sent.append('telegram')
        except requests.RequestException as exc:
            # The URL carries the bot token: log the failure class only, never the exception text.
            logger.error("Security alert Telegram failed: %s", type(exc).__name__)
    if not sent:
        logger.warning("ALERT_UNDELIVERED (no channel delivered it): %s", subject)
    return sent
