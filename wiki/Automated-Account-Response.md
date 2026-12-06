# Automated Account Response

Scores accounts for signs of abuse, then alerts on the risky ones or locks them. Nothing is ever deleted: a
lock sets `is_active=False`, every decision is recorded, and a person can revert it from the admin.

Turn it on in Django admin → **Security Settings** → *Automated Account Response* (`auto_response_enabled`). It
starts in **dry-run** (`auto_response_dry_run`): it records and notifies what it would do and changes no
account. Untick dry-run to enforce. Dry-run also governs the unverified-account expiry.

## When accounts are scored

| Source | Trigger |
|--------|---------|
| `signup` | django-allauth's `user_signed_up`, connected automatically (social signups included). Without allauth, call `nai_security.response.evaluate_account(user, ip, source="signup")` after creating the account |
| `login` | Django's `user_logged_in`, for every login |
| `sweep` | The `security.sweep_account_risk` task re-scores active accounts that joined within `risk_sweep_days`, newest first, up to `NAI_SECURITY_SWEEP_BATCH` a run. An account that fails to score is logged and skipped |

Only active accounts are scored, and only while `auto_response_enabled` is on. `evaluate_account` returns the
`AutomatedAction` it recorded, or `None`.

## Signals and points

`NAI_SECURITY_RISK_SIGNALS` lists the signal functions as dotted paths. `NAI_SECURITY_RISK_POINTS` is a JSON
object of points. Both are required; the recommended values:

| Signal (`nai_security.response.scoring.`) | Fires when | Point names (recommended) |
|-------------------------------------------|------------|---------------------------|
| `blocked_domain` | The email domain matches an active Blocked Domains row, its own or a parent's with `include_subdomains`; the reason says whether the row was added before or after signup | `blocked_domain` (50) |
| `undeliverable_domain` | The domain is reserved or, with `mx_check_enabled`, has no mail server | `undeliverable_domain` (30), plus `verified_undeliverable` (40) when the account is verified anyway |
| `signup_burst` | A per-domain `SIGNUP_VELOCITY` trip for the account's registrable domain within `signup_domain_window_minutes` of signup | `signup_burst` (30) |
| `many_countries` | Logins from `risk_country_count` countries or more within `risk_country_hours` | `many_countries` (30) |
| `suspicious_logins` | Login History rows flagged suspicious | `suspicious_login` (15) each, at most `suspicious_login_cap` (45) |
| `captcha_failures` | `CAPTCHA_FAIL` from the signup IP (else the first login IP) within `NAI_SECURITY_RISK_CAPTCHA_WINDOW_MINUTES` of signup | `captcha_failures` (20) |

```dotenv
NAI_SECURITY_RISK_POINTS='{"blocked_domain":50,"undeliverable_domain":30,"verified_undeliverable":40,"signup_burst":30,"many_countries":30,"suspicious_login":15,"suspicious_login_cap":45,"captcha_failures":20}'
```

`NAI_SECURITY_RISK_POINTS` is the whole table, not merged over built-in points. Django refuses to start unless
each of the eight names holds an integer. Extra keys are allowed.

`many_countries` and `suspicious_logins` read Login History, so they need `login_history_enabled`.
`signup_burst` and `captcha_failures` measure from `date_joined` and stay silent without it.

**Your own signal:** a function `(context) -> (points, reason) | None`, added to `NAI_SECURITY_RISK_SIGNALS`.
`context` carries `user`, `row` (the Security Settings row), `signup_ip`, `now`, `email`, `domain`, `joined`
and `first_ip()`. Only positive points count. A signal that raises is logged and skipped.

## Alert and lock

| Score | Action | Logged |
|-------|--------|--------|
| `risk_alert_score` (default 40) or more | Alert: a notification | `ACCOUNT_FLAGGED` |
| `risk_lock_score` (default 80) or more | Lock: `is_active=False` and the account's sessions ended | `ACCOUNT_AUTO_LOCKED` (`ACCOUNT_FLAGGED` in dry-run) |

Both scores must be at least 1. Within `NAI_SECURITY_RISK_REALERT_HOURS` an account is not alerted on again
after any decision, and not locked again after a lock or expiry; dry-run and enforced decisions are counted
apart. None of these log events counts toward the IP auto-blocker.

## Guardrails

These accounts are only ever alerted on, never locked or expired. The alert's reasons say why
(`not locked: staff account`):

- staff and superusers
- users with an active, unexpired `WhitelistedUser` row
- accounts your `NAI_SECURITY_PROTECTED_ACCOUNT_CHECK` returns True for: a dotted path to `(user) -> bool`, e.g.
  a paying-customer check. Empty protects no one beyond this list. If the check raises, the account is protected
- accounts a person reverted an earlier automated action on
- every account, when the user model has no `is_active` field

Custom user models without `is_staff` or `is_superuser` work. Without `date_joined` or `is_active`, the sweep and
the expiry return `no-date_joined` / `no-is_active` and do nothing.

## Circuit breaker

More than `auto_lock_limit` (default 10) real locks and expiries within `auto_lock_window_minutes` (default 60)
trips the breaker. From then on, locks become alerts and the expiry stops, until a person resets it. The trip
logs `AUTO_RESPONSE_TRIPPED` and sends an alert.

Workers that lock at the same moment take a row lock on the Security Settings row, so they count one at a time
and cannot overshoot the limit. Dry-run decisions never count.

`auto_response_tripped` and `auto_response_tripped_at` are read-only in the form. To resume, select the
Security Settings row in its change list and run the admin action **Reset auto-response circuit breaker**. The
reset is recorded in the admin history. `auto_response_tripped_at` stays, so only deactivations after the trip
count toward the next one.

## Unverified-account expiry

`unverified_expiry_enabled` deactivates accounts that have no verified email and no social login
`unverified_expiry_hours` (default 72) after they joined. It never deletes, and dry-run applies.

- **Verification source:** django-allauth (a verified `EmailAddress` or a `SocialAccount`, filtered in SQL), or
  `NAI_SECURITY_EMAIL_VERIFIED_CHECK`, a dotted path to `(user) -> bool`. Empty uses allauth. The predicate is
  called for every old active account not yet handled, so keep it cheap.
- **Skipped:** staff, superusers, whitelisted and protected accounts, and accounts already expired (a dry-run
  expiry does not count for an enforced run).
- **Batch:** `NAI_SECURITY_EXPIRY_BATCH` expiries a run. The batch limits expiries, not accounts scanned.
- **One summary alert** per run that expired anyone, never one per account.

The task returns a status:

| Status | Meaning |
|--------|---------|
| `success` | Ran; `expired` counts the accounts |
| `disabled` | `unverified_expiry_enabled` is off |
| `no-verification-source` | Neither allauth nor `NAI_SECURITY_EMAIL_VERIFIED_CHECK` |
| `no-is_active`, `no-date_joined` | The user model lacks that field |
| `paused` | The circuit breaker stopped the run |

## Sessions and tokens

A lock or expiry deletes every session Login History recorded for the account. Django's `ModelBackend` rejects an inactive
user on their next request, so any other session login ends too. Token auth, or `AllowAllUsersModelBackend`,
does not check `is_active`: revoke those in an `account_flagged` receiver.

## The `account_flagged` signal

Sent after every decision, dry-run ones included, with `user`, `score`, `reasons`, `action` (`alert`, `lock` or
`expire`) and `dry_run`. A receiver that raises is logged; it never breaks the caller.

```python
# myapp/receivers.py (import it from AppConfig.ready)
from django.dispatch import receiver

from nai_security.response import account_flagged


@receiver(account_flagged)
def revoke_tokens(sender, user, score, reasons, action, dry_run, **kwargs):
    if action in ("lock", "expire") and not dry_run:
        ApiToken.objects.filter(user=user).update(revoked=True)  # your own token model
```

## Notifications

Account alerts go out whatever `notify_on_auto_block` says. Channels are `notification_email` and Telegram, as
for every other alert (see [[Configuration]]).

| Alert | Hourly cap |
|-------|------------|
| A real lock or expiry, the breaker trip, the expiry summary | Never capped (critical) |
| Every other alert, dry-run ones included | `NAI_SECURITY_ALERTS_PER_HOUR`, shared with all other alerts |

The first alert over the cap is replaced by one notice; the rest of that hour are dropped and logged as
`ALERT_DROPPED`. With no channel set, alerts are dropped and logged, and `check --deploy` reports `W019`.

## Automated Actions admin

Every decision is an `AutomatedAction` row: action, dry-run, user, score, reasons, source, time. The admin list
is read-only; rows cannot be added or deleted. Select rows and run **Revert: re-activate the account** to set
`is_active=True` on locked or expired accounts. Who reverted and when are recorded. Alerts, dry-run rows and
rows already reverted are skipped. A reverted account is only ever alerted on afterwards.

## Tasks

| Task | Schedule |
|------|----------|
| `security.sweep_account_risk` | Every 15 minutes, with `auto_response_enabled` |
| `security.expire_unverified_accounts` | Hourly, with `unverified_expiry_enabled` |

See [[Celery-Tasks]].

## Settings

| Setting | Used for |
|---------|----------|
| `NAI_SECURITY_RISK_SIGNALS` | Signal functions |
| `NAI_SECURITY_RISK_POINTS` | Points per signal |
| `NAI_SECURITY_RISK_CAPTCHA_WINDOW_MINUTES` | `captcha_failures` window |
| `NAI_SECURITY_RISK_REALERT_HOURS` | Quiet time per account |
| `NAI_SECURITY_SWEEP_BATCH` | Accounts per sweep |
| `NAI_SECURITY_EXPIRY_BATCH` | Expiries per run |
| `NAI_SECURITY_EMAIL_VERIFIED_CHECK` | Verified-account predicate |
| `NAI_SECURITY_PROTECTED_ACCOUNT_CHECK` | Protected-account predicate |
| `NAI_SECURITY_ALERTS_PER_HOUR` | Alert cap |

All are required and set in `.env`. Format and recommended values: [[Configuration]] → *Django settings*.

## Deploy checks

| ID | Flags |
|----|-------|
| `nai_security.W019` | `notify_on_auto_block`, `auto_response_enabled` or `unverified_expiry_enabled` is on with no notification channel |
| `nai_security.W021` | `NAI_SECURITY_PROTECTED_ACCOUNT_CHECK` or `NAI_SECURITY_EMAIL_VERIFIED_CHECK` cannot be imported |
| `nai_security.W022` | `unverified_expiry_enabled` with neither allauth nor `NAI_SECURITY_EMAIL_VERIFIED_CHECK` |

Next: [[Signup-Protection]] · [[Admin-Guide]]
