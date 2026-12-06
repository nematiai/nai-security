from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models


class SecuritySettingsResponse(models.Model):
    """Automated account response. Off by default; once on, dry-run until a person switches it to enforce."""

    auto_response_enabled = models.BooleanField(
        default=False,
        help_text="Score accounts on signup, login and a periodic sweep, then alert on or lock the risky ones",
    )
    auto_response_dry_run = models.BooleanField(
        default=True,
        help_text="Record and notify what would happen but change no account. Untick to enforce. Also governs "
        "unverified-account expiry",
    )
    risk_alert_score = models.PositiveIntegerField(
        default=40, validators=[MinValueValidator(1)], help_text="Score at which an account is flagged"
    )
    risk_lock_score = models.PositiveIntegerField(
        default=80,
        validators=[MinValueValidator(1)],
        help_text="Score at which an account is locked (is_active=False, sessions ended)",
    )
    risk_country_count = models.PositiveIntegerField(
        default=3, validators=[MinValueValidator(2)], help_text="Distinct login countries that count as a signal"
    )
    risk_country_hours = models.PositiveIntegerField(
        default=24, validators=[MinValueValidator(1), MaxValueValidator(720)]
    )
    risk_sweep_days = models.PositiveIntegerField(
        default=7,
        validators=[MinValueValidator(1), MaxValueValidator(90)],
        help_text="How far back the periodic sweep re-scores accounts",
    )
    auto_lock_limit = models.PositiveIntegerField(
        default=10,
        validators=[MinValueValidator(1)],
        help_text="Circuit breaker: after this many automated locks and expiries within the window, the next one "
        "stops them all",
    )
    auto_lock_window_minutes = models.PositiveIntegerField(
        default=60, validators=[MinValueValidator(1), MaxValueValidator(1440)]
    )
    auto_response_tripped = models.BooleanField(
        default=False,
        help_text="Set by the circuit breaker: every lock becomes an alert and expiry stops until a person runs "
        "the 'Reset auto-response circuit breaker' admin action",
    )
    auto_response_tripped_at = models.DateTimeField(null=True, blank=True)
    unverified_expiry_enabled = models.BooleanField(
        default=False,
        help_text="Deactivate accounts with no verified email and no social login after the hours below. Never deletes",
    )
    unverified_expiry_hours = models.PositiveIntegerField(default=72, validators=[MinValueValidator(1)])

    class Meta:
        abstract = True
