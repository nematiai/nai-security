"""Deactivate accounts that never verified an email address and never signed in through a social
provider. Deterministic, dry-run aware, reversible from the admin, and it never deletes."""

import logging
from datetime import timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db.models import Exists, OuterRef
from django.utils import timezone

from ..alerts import send_alert
from ..models import AutomatedAction, SecuritySettings
from .accounts import (
    _predicate,
    missing_field,
    protection,
    unprivileged,
    unverified,
    verification_available,
    whitelisted,
)
from .actions import handled_recently, record

logger = logging.getLogger(__name__)


def expire_unverified_accounts() -> dict:
    row = SecuritySettings.get_settings()
    if not row.unverified_expiry_enabled:
        return {'status': 'disabled'}
    user_model = get_user_model()
    if not verification_available():
        logger.warning("unverified_expiry_enabled needs allauth or NAI_SECURITY_EMAIL_VERIFIED_CHECK; nothing expired")
        return {'status': 'no-verification-source'}
    missing = missing_field(user_model, 'is_active', 'date_joined')
    if missing:
        return {'status': missing}
    hours, dry_run = row.unverified_expiry_hours, row.auto_response_dry_run
    handled = AutomatedAction.objects.filter(user=OuterRef('pk'), action='expire', dry_run=dry_run)
    old = unprivileged(
        user_model.objects.filter(is_active=True, date_joined__lt=timezone.now() - timedelta(hours=hours))
    )
    old = old.filter(~Exists(handled), ~Exists(whitelisted(OuterRef('pk'))))
    check = _predicate('NAI_SECURITY_EMAIL_VERIFIED_CHECK')
    batch = int(settings.NAI_SECURITY_EXPIRY_BATCH)
    expired: list[int] = []
    status = 'success'
    for user in (old if check else unverified(old)).order_by('date_joined').iterator():
        if len(expired) >= batch:
            break
        if (check and check(user)) or protection(user) or handled_recently(user, 'expire', dry_run):
            continue
        if record(user, 'expire', 0, [f"no verified email after {hours} h"], 'expiry', dry_run, notify=False) is None:
            status = 'paused'
            break
        expired.append(user.pk)
    if expired:
        verb = "[dry-run] would deactivate" if dry_run else "deactivated"
        send_alert("Unverified accounts expired", f"{verb} {len(expired)} unverified accounts", critical=True)
    return {'status': status, 'expired': len(expired), 'dry_run': dry_run}
