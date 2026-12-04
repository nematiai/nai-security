import hashlib
import logging
import time

from django.apps import apps
from django.contrib.auth import get_user_model
from django.contrib.auth.signals import user_logged_in, user_login_failed
from django.core.cache import cache
from django.dispatch import receiver
from django.utils import timezone

from .models import LoginHistory, SecurityLog, SecuritySettings
from .services.auto_blocker import AutoBlocker
from .utils import get_client_ip, get_country_from_ip, parse_user_agent

logger = logging.getLogger(__name__)


@receiver(user_logged_in)
def log_successful_login(sender, request, user, **kwargs):
    """Log successful login and detect anomalies."""
    try:
        settings = SecuritySettings.get_settings()

        if not settings.login_history_enabled:
            return

        ip_address = get_client_ip(request)
        country_code = get_country_from_ip(ip_address) or ''
        user_agent = request.META.get('HTTP_USER_AGENT', '')
        ua_info = parse_user_agent(user_agent)

        # Check for suspicious activity
        is_suspicious = False
        suspicious_reasons = []

        # Check if new country
        if settings.alert_on_new_country and country_code and LoginHistory.is_new_country(user, country_code):
            is_suspicious = True
            suspicious_reasons.append(f"New country: {country_code}")

        # Check if new IP
        if settings.alert_on_new_ip and LoginHistory.is_new_ip(user, ip_address):
            is_suspicious = True
            suspicious_reasons.append(f"New IP: {ip_address}")

        # Check for too many countries in a day
        if settings.max_countries_per_day > 0:
            today = timezone.localdate()
            today_countries = (
                LoginHistory.objects.filter(user=user, created_at__date=today)
                .values_list('country_code', flat=True)
                .distinct()
            )

            if len(set(today_countries)) >= settings.max_countries_per_day:
                is_suspicious = True
                suspicious_reasons.append(f"Multiple countries today: {len(set(today_countries))}")

        # Create login history record
        LoginHistory.objects.create(
            user=user,
            ip_address=ip_address,
            country_code=country_code,
            user_agent=user_agent,
            device_type=ua_info.get('device_type', ''),
            browser=ua_info.get('browser', ''),
            os=ua_info.get('os', ''),
            is_suspicious=is_suspicious,
            suspicious_reason='; '.join(suspicious_reasons) if suspicious_reasons else '',
            session_key=request.session.session_key or '',
        )

        # Log suspicious activity
        if is_suspicious:
            SecurityLog.log_event(
                ip_address=ip_address,
                action='SUSPICIOUS_LOGIN',
                path=request.path,
                method='POST',
                country_code=country_code,
                user_agent=user_agent,
                user_email=user.email if hasattr(user, 'email') else '',
                details='; '.join(suspicious_reasons),
            )
            logger.warning(f"Suspicious login: {user} from {ip_address} ({country_code}) - {suspicious_reasons}")

    except Exception:
        logger.exception("Error logging login")


@receiver(user_login_failed)
def block_username_spray(sender, credentials, request=None, **kwargs):
    """Block an IP that fails logins for auto_block_spray_usernames different usernames
    within the window; axes locks per username, so a spray across accounts never trips it."""
    if request is None or request.headers.get('Sec-Fetch-Site') in ('cross-site', 'same-site'):
        return
    try:
        settings = SecuritySettings.get_settings()
        if not settings.auto_block_spray_usernames:
            return
        keys = ('username', 'email', get_user_model().USERNAME_FIELD)
        username = next((str(credentials[k]) for k in keys if credentials.get(k)), '').strip().lower()
        if not username:
            return
        ip_address = get_client_ip(request)
        window = settings.auto_block_spray_window_minutes * 60
        cache_key = f"sec_spray:{ip_address}"
        now = time.time()
        seen = {h: t for h, t in (cache.get(cache_key) or {}).items() if now - t < window}
        seen[hashlib.sha256(username.encode()).hexdigest()[:16]] = now
        if len(seen) < settings.auto_block_spray_usernames:
            cache.set(cache_key, seen, window)
            return
        cache.delete(cache_key)
        minutes = settings.auto_block_spray_window_minutes
        AutoBlocker.block_ip(ip_address, f"Username spray: {len(seen)} usernames in {minutes} min", len(seen))
    except Exception:
        logger.exception("Username spray check failed")


# Django-axes signal integration
if apps.is_installed('axes'):
    from axes.signals import user_locked_out

    @receiver(user_locked_out)
    def handle_user_locked_out(sender, request, username, ip_address, **kwargs):
        """Log when django-axes locks out a user."""
        from .utils import get_client_ip

        # ip_address is a non-nullable GenericIPAddressField: a sentinel string
        # raises on save, and losing the lockout record is worse than an
        # unspecified address. The parentheses matter — without them the
        # `if request` guard swallowed ip_address too.
        ip = ip_address or (get_client_ip(request) if request else None) or '0.0.0.0'  # noqa: S104 — a log value, not a bind address
        user_agent = request.META.get('HTTP_USER_AGENT', '') if request else ''
        country_code = getattr(request, 'country_code', '') if request else ''

        try:
            SecurityLog.log_event(
                ip_address=ip,
                action='AXES_LOCK',
                path=request.path if request else '/login/',
                method='POST',
                country_code=country_code,
                user_agent=user_agent,
                user_email=username or '',
                details='User locked out after failed attempts',
            )
        except Exception:
            logger.exception("Error logging axes lockout")
        logger.warning(f"AXES_LOCK: {ip} - Username: {username}")

else:
    logger.debug("django-axes not in INSTALLED_APPS, skipping signal registration")
