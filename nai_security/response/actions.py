"""The response to a score: alert or lock. Protected accounts are only ever alerted on, dry-run changes
nothing, and a circuit breaker stops every automated lock and expiry after too many of them."""

import logging
from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from ..alerts import send_alert
from ..cache import cache
from ..models import AutomatedAction, SecurityLog, SecuritySettings
from ..signup.velocity import email_domain
from ..utils import _valid_ip
from .accounts import deactivate, email_of, protection
from .events import account_flagged

logger = logging.getLogger(__name__)

SYSTEM_IP = '0.0.0.0'  # noqa: S104
PAUSED = "auto-locking paused by the circuit breaker"


def decide(row, score: int) -> str | None:
    if score >= row.risk_lock_score:
        return 'lock'
    return 'alert' if score >= row.risk_alert_score else None


def respond(row, user, score: int, reasons, source: str, ip: str | None = None) -> AutomatedAction | None:
    action, dry_run = decide(row, score), row.auto_response_dry_run
    if action is None or not user.is_active or handled_recently(user, action, dry_run):
        return None
    reasons = list(reasons)
    refusal = protection(user) if action == 'lock' else None
    if not refusal:
        entry = record(user, action, score, reasons, source, dry_run, ip)
        if entry is not None:
            return entry
        refusal = PAUSED
    if handled_recently(user, 'alert', dry_run):
        return None
    return record(user, 'alert', score, [*reasons, f"not locked: {refusal}"], source, dry_run, ip)


def handled_recently(user, action: str, dry_run: bool) -> bool:
    hours = int(settings.NAI_SECURITY_RISK_REALERT_HOURS)
    covering = AutomatedAction.DEACTIVATING if action in AutomatedAction.DEACTIVATING else ('alert', 'lock', 'expire')
    since = timezone.now() - timedelta(hours=hours)
    return AutomatedAction.objects.filter(
        user=user, action__in=covering, dry_run=dry_run, created_at__gte=since
    ).exists()


def record(user, action, score, reasons, source, dry_run, ip=None, notify=True) -> AutomatedAction | None:
    """Store the decision, apply it unless dry-run, log it, notify, and tell the host. None when the
    circuit breaker refused a real lock or expiry."""
    fields = {'user': user, 'action': action, 'score': score, 'reasons': reasons, 'source': source}
    real = action in AutomatedAction.DEACTIVATING and not dry_run
    entry = _deactivate_within_limit(fields) if real else AutomatedAction.objects.create(dry_run=dry_run, **fields)
    if entry is None:
        return None
    verb = f"[dry-run] would {action}" if dry_run else action
    summary = (
        f"{verb} user #{user.pk} (domain {email_domain(email_of(user)) or '-'}) score {score}: {'; '.join(reasons)}"
    )
    log_action = 'ACCOUNT_AUTO_LOCKED' if action == 'lock' and not dry_run else 'ACCOUNT_FLAGGED'
    SecurityLog.log_event(ip_address=_valid_ip(ip) or SYSTEM_IP, action=log_action, path=source, details=summary[:1000])
    if notify:
        send_alert(f"Account {verb}", summary, always=True, critical=real)
    for receiver, error in account_flagged.send_robust(
        sender=AutomatedAction, user=user, score=score, reasons=reasons, action=action, dry_run=dry_run
    ):
        if isinstance(error, Exception):
            logger.error("account_flagged receiver %r failed: %s", receiver, error)
    return entry


def _deactivate_within_limit(fields) -> AutomatedAction | None:
    """Record and apply one real deactivation, or trip the breaker at auto_lock_limit and return None.
    The locked settings row serialises workers, so concurrent ones cannot overshoot the limit."""
    with transaction.atomic():
        row = SecuritySettings.objects.select_for_update().get_or_create(pk=1)[0]
        if row.auto_response_tripped:
            return None
        now = timezone.now()
        since = now - timedelta(minutes=row.auto_lock_window_minutes)
        if row.auto_response_tripped_at:
            since = max(since, row.auto_response_tripped_at)
        recent = AutomatedAction.objects.filter(
            action__in=AutomatedAction.DEACTIVATING, dry_run=False, created_at__gte=since
        ).count()
        if recent < row.auto_lock_limit:
            entry = AutomatedAction.objects.create(dry_run=False, **fields)
            deactivate(fields['user'])
            return entry
        SecuritySettings.objects.filter(pk=row.pk).update(auto_response_tripped=True, auto_response_tripped_at=now)
        details = (f"{recent} automated locks and expiries in {row.auto_lock_window_minutes} min (limit "
                   f"{row.auto_lock_limit}): all stopped, alerts only until a person resets it in admin")  # fmt: skip
        SecurityLog.log_event(ip_address=SYSTEM_IP, action='AUTO_RESPONSE_TRIPPED', path='system', details=details)
    cache.delete('security_settings')
    send_alert("Auto-response circuit breaker tripped", details, always=True, critical=True)
    return None
