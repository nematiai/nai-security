"""Security alerts by email and Telegram, capped per hour so an attack cannot flood the channel."""

import logging
import time

import requests
from django.conf import settings
from django.core.mail import send_mail

from .cache import hit

logger = logging.getLogger(__name__)

TELEGRAM_URL = "https://api.telegram.org/bot{token}/sendMessage"


def send_alert(subject: str, message: str) -> None:
    """Queue an alert on Celery, or send it inline without Celery. Never raises."""
    from .models import SecuritySettings

    try:
        row = SecuritySettings.get_settings()
        if not row.notify_on_auto_block or not (row.notification_email or row.telegram_notifications):
            return
        cap = int(getattr(settings, 'NAI_SECURITY_ALERTS_PER_HOUR', 30))
        if hit(f"sec_alerts:{int(time.time() // 3600)}", 3600) > cap:
            logger.warning("ALERT_DROPPED (over %s/hour): %s", cap, subject)
            return
        from .tasks import send_security_alert

        queue = getattr(send_security_alert, 'delay', None)
        if queue is not None:
            try:
                queue(subject, message)
                return
            except Exception:  # noqa: BLE001 — a broker outage must not cost the alert
                logger.warning("Alert queue unavailable, sending inline: %s", subject)
        deliver(subject, message)
    except Exception:
        logger.exception("Security alert failed: %s", subject)


def deliver(subject: str, message: str) -> list[str]:
    """Send to every configured channel; return the ones that worked."""
    from .models import SecuritySettings

    row = SecuritySettings.get_settings()
    sent = []
    if row.notification_email:
        try:
            send_mail(f"[nai-security] {subject}", message, None, [row.notification_email])
            sent.append('email')
        except Exception:
            logger.exception("Security alert email failed")
    token = getattr(settings, 'NAI_SECURITY_TELEGRAM_BOT_TOKEN', '')
    chat_id = getattr(settings, 'NAI_SECURITY_TELEGRAM_CHAT_ID', '')
    if row.telegram_notifications and token and chat_id:
        try:
            response = requests.post(
                TELEGRAM_URL.format(token=token),
                json={'chat_id': chat_id, 'text': f"{subject}\n{message}"[:4096]},
                timeout=10,
            )
            response.raise_for_status()
            sent.append('telegram')
        except requests.RequestException as exc:
            # The URL carries the bot token: log the failure class only, never the exception text.
            logger.error("Security alert Telegram failed: %s", type(exc).__name__)
    return sent
