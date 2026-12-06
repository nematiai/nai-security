"""Risk signals for one account. Each takes a Context and returns (points, reason) or None. The list is
NAI_SECURITY_RISK_SIGNALS (dotted paths) and the points NAI_SECURITY_RISK_POINTS; both are required settings."""

import dataclasses
import functools
import logging
from datetime import datetime, timedelta

from django.conf import settings
from django.utils import timezone
from django.utils.module_loading import import_string

from ..models import BlockedDomain, LoginHistory, SecurityLog
from ..signup.domains import is_undeliverable_domain
from ..signup.registrable import registrable_domain
from ..signup.velocity import email_domain
from ..utils import _valid_ip
from .accounts import email_of, email_verified

logger = logging.getLogger(__name__)


def points(name: str) -> int:
    return int(settings.NAI_SECURITY_RISK_POINTS[name])


@dataclasses.dataclass
class Context:
    user: object
    row: object
    signup_ip: str | None = None
    now: datetime = dataclasses.field(default_factory=timezone.now)

    @functools.cached_property
    def email(self) -> str:
        return email_of(self.user)

    @functools.cached_property
    def domain(self) -> str:
        return email_domain(self.email)

    @property
    def joined(self) -> datetime | None:
        return getattr(self.user, 'date_joined', None)

    def first_ip(self) -> str | None:
        if self.signup_ip:
            return _valid_ip(self.signup_ip)
        logins = LoginHistory.objects.filter(user=self.user).order_by('created_at')
        return logins.values_list('ip_address', flat=True).first()


def blocked_domain(ctx):
    row = BlockedDomain.blocking(ctx.domain).first() if ctx.domain else None
    if row:
        when = 'after signup' if ctx.joined and row.created_at >= ctx.joined else 'before signup'
        return points('blocked_domain'), f"email domain is blocked ({row.domain_type}, added {when})"
    return None


def undeliverable_domain(ctx):
    if not ctx.email or not is_undeliverable_domain(ctx.email, row=ctx.row):
        return None
    if email_verified(ctx.user):
        total = points('undeliverable_domain') + points('verified_undeliverable')
        return total, "email domain cannot receive mail, yet the account is marked verified"
    return points('undeliverable_domain'), "email domain cannot receive mail"


def signup_burst(ctx):
    if not (ctx.domain and ctx.joined):
        return None
    window = timedelta(minutes=ctx.row.signup_domain_window_minutes)
    trips = SecurityLog.objects.filter(
        action='SIGNUP_VELOCITY',
        details__startswith='domain ',
        details__endswith=f"domain={registrable_domain(ctx.domain)}",
        created_at__range=(ctx.joined - window, ctx.joined + window),
    )
    return (points('signup_burst'), "signed up during a velocity trip for its email domain") if trips.exists() else None


def many_countries(ctx):
    since = ctx.now - timedelta(hours=ctx.row.risk_country_hours)
    logins = LoginHistory.objects.filter(user=ctx.user, created_at__gte=since).exclude(country_code='')
    countries = logins.values('country_code').distinct().count()
    if countries >= ctx.row.risk_country_count:
        return points('many_countries'), f"logins from {countries} countries in {ctx.row.risk_country_hours} h"
    return None


def suspicious_logins(ctx):
    count = LoginHistory.objects.filter(user=ctx.user, is_suspicious=True).count()
    if count:
        return min(points('suspicious_login') * count, points('suspicious_login_cap')), f"{count} suspicious logins"
    return None


def captcha_failures(ctx):
    ip = ctx.first_ip()
    if not (ip and ctx.joined):
        return None
    window = timedelta(minutes=int(settings.NAI_SECURITY_RISK_CAPTCHA_WINDOW_MINUTES))
    failures = SecurityLog.objects.filter(
        action='CAPTCHA_FAIL', ip_address=ip, created_at__range=(ctx.joined - window, ctx.joined + window)
    ).count()
    return (points('captcha_failures'), f"{failures} CAPTCHA failures from the signup IP") if failures else None


def score_account(user, row, signup_ip: str | None = None) -> tuple[int, list[str]]:
    ctx = Context(user, row, signup_ip)
    total, reasons = 0, []
    for path in settings.NAI_SECURITY_RISK_SIGNALS:
        try:
            result = import_string(path)(ctx)
        except Exception:
            logger.exception("Risk signal %s failed", path)
            continue
        if result and result[0] > 0:
            total += int(result[0])
            reasons.append(str(result[1]))
    return total, reasons
