# NAI Security

[![PyPI version](https://img.shields.io/pypi/v/nai-security)](https://pypi.org/project/nai-security/)
[![Django Packages](https://img.shields.io/badge/Django_Packages-nai--security-8c3c26)](https://djangopackages.org/packages/p/nai-security/)

Django security package: IP, network, country, email and user-agent blocking, rate limits, honeypots, login-attack detection and django-axes lockout.

**Docs:** https://nematiai.github.io/nai-security/  
**Wiki:** https://github.com/nematiai/nai-security/wiki  
**Wiki source in repo:** [`wiki/`](https://github.com/nematiai/nai-security/tree/main/wiki)  
**NEMATI AI:** https://nemati.ai

## Features

- **IP Blocking** - Block specific IPs manually or automatically
- **Country Blocking** - Block/allow countries using GeoIP
- **Email Blocking** - Helpers + admin lists for signup/login in your app (not request middleware)
- **Domain Blocking** - Helpers + admin lists for disposable/spam domains
- **User Agent Blocking** - Block bots, scrapers, attack tools
- **Header Stripping** - Remove `Server`, `X-Powered-By` and similar so scanners cannot fingerprint the stack
- **Injection Signatures** - Match requests against SQLi, NoSQL, GraphQL, LDAP, XPath, SSTI, XXE, HQL, path traversal, Log4Shell, Shellshock, command injection, cloud-metadata SSRF, attack-tool callbacks, XSS and null-byte patterns across the path, query string, every header, cookies, form fields, upload file names and JSON, XML or text bodies, with no length past which a payload hides. **Log-only by default**
- **Passive Response Scan** - Opt-in inspection of *our own* responses for internal IPs, database errors, stack traces, key material, secrets in HTML comments and missing security headers
- **Deploy Checks** - `manage.py check --deploy` flags exposure Django's own checks miss (dangerous routes, default admin prefix, Django-served static, `ALLOWED_HOSTS = ['*']`, open CORS, a zero or bogus proxy count, an unreadable GeoIP database, a `robots.txt` that maps your secrets, request limits turned off, a weak first password hasher, SameSite `None` cookies, `USE_X_FORWARDED_HOST` or `SECURE_PROXY_SSL_HEADER` without a trusted proxy, SQL built from text, no password validators, loose CSRF trusted origins, scraper rules without exempt API paths)
- **Path Blocking** - Reject scanner probes for dotfiles (`/.git`, `/.env`, `/.ssh`), leak paths (`/server-status`, `/phpinfo`) and leftover files by extension (`.bak`, `.sql`, `.log`, `.php`), keeping `/.well-known/` reachable
- **Rate Limiting** - Enforces admin-configured `RateLimitRule` path limits per IP, user or API key, fixed or sliding window, with `Retry-After`
- **Network Blocks & Feeds** - CIDR blocks, IPv6 `/64` grouping, opt-in Spamhaus DROP and Tor exit lists behind a feed guard
- **Scrapers** - Pages refused to HTTP libraries, headless browsers and site copiers; cloud-hosting traffic and page floods held behind Turnstile, with search engines, link previews and your API paths left alone
- **Crawler Checks** - AI crawlers blocked by purpose (training / search / assistant), fake Googlebot/Bingbot/GPTBot/ClaudeBot caught by published IP ranges
- **Login Attacks** - Credential-stuffing detection, Have I Been Pwned password check, hosting-network flags (GeoLite2-ASN)
- **Honeypots** - Decoy paths and a hidden form field
- **AI Attack Agents** - Agentic attack frameworks (ARTEX, HexStrike, CyberStrikeAI, Decepticon) refused and their IP blocked on the first request; an AI page reader followed by hostile traffic blocked; probing spread over rotating proxy IPs alerted
- **Private pages and origin** - Admin, API docs and schema open only to your team through Cloudflare Access, checked on your server too; requests that skip Cloudflare refused
- **Challenge & Edge** - Turnstile challenge for auto-blocked visitors; blocks pushed to Cloudflare
- **Alerts & Dashboard** - Email / Telegram alerts, admin security dashboard, CSP report endpoint, `security.txt`
- **Login History** - Track user logins with anomaly detection
- **Auto-Blocking** - Automatically block IPs/countries based on attack patterns, with optional escalating ban length
- **Security Logs** - Comprehensive logging of all security events
- **Axes Integration** - Dynamic login attempt limits, cooloff time, and per-attempt expiry via admin panel (requires django-axes >= 8.3)
- **Whitelisted Users** - Exempt specific users from security checks
- **Signup Protection** - Signup velocity limits that ignore the client IP (global and per email domain), server-side CAPTCHA (Turnstile), reserved and mail-less domain checks
- **Automated Account Response** - Risk scoring at signup, login and on a sweep; alerts and reversible locks behind guardrails (dry-run by default, protected accounts, circuit breaker)

## Installation

```bash
pip install nai-security
```

With Django integration extras (axes, import-export, unfold, redis):

```bash
pip install nai-security[all]
```

Each extra also needs its app in `INSTALLED_APPS` to become active (`"axes"`, `"unfold"`,
`"import_export"`). Installing an extra without listing its app is safe — the feature is just off.

Background tasks extra (not included in `[all]`):

```bash
pip install nai-security[celery]
```

Private pages extra (not included in `[all]`): `[access]` to check Cloudflare Access sign-ins.

Signup protection extras (not included in `[all]`): `[dns]` for the MX check, `[psl]` to count signup limits
per registrable domain.

Or install from GitHub:

```bash
pip install git+https://github.com/nematiai/nai-security.git
```

## Configuration (required)

nai-security ships no values for its settings: every `NAI_SECURITY_*` setting and `GEOIP_PATH` is yours to set. If one is missing, Django does not start and the error names each missing key, never a value. Every key, its
format and what it controls: [Configuration](https://nematiai.github.io/nai-security/Configuration/).

Load them from the environment in `settings.py`, or set them from your own config loader:

```python
from nai_security.conf import from_environ

globals().update(from_environ())
```

- **Secrets** must be present too; leave one empty and that feature is off. Never commit your `.env` and never copy it
  into an image.
- **`NAI_SECURITY_TRUST_PROXY_HEADERS` is the number of reverse proxies, not a boolean.** Get the count wrong and every
  client IP is wrong; `check --deploy` reports it as `nai_security.W007`.
- **An exempt path skips every check.** A trailing `*` exempts a whole subtree.

## Quick Start

### 1. Add to INSTALLED_APPS

```python
INSTALLED_APPS = [
    ...
    "nai_security",
]
```

### 2. Add Middleware

> **Important:** `nai_security.middleware.SecurityMiddleware` **must** be placed **after** `django.contrib.auth.middleware.AuthenticationMiddleware`. The package validates this at startup and raises `ImproperlyConfigured` if misordered.

```python
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",  # must be before
    "django.contrib.messages.middleware.MessageMiddleware",
    "nai_security.middleware.SecurityMiddleware",  # after auth
    "nai_security.middleware.RateLimitLoggingMiddleware",  # optional
    "nai_security.middleware.PassiveScanMiddleware",  # optional, see below
]
```

`PassiveScanMiddleware` reads every response body it is allowed to see. It is opt-in for that
reason: add it once you want leak reporting, and cap the read with
`NAI_SECURITY_PASSIVE_MAX_BYTES`. It never blocks and never edits a response.

### 3. Configure Settings

Set every key and add the loader, as shown in [Configuration (required)](#configuration-required). Without them Django
refuses to start.

### 4. Run Migrations

```bash
python manage.py migrate
```

### 5. Download GeoIP Database

```bash
python manage.py download_geoip
```

## Dependencies

**Required:**
- Django >= 5.2.18, < 7, except 6.0–6.0.7 and 6.1.0 (open security advisories; 6.0.8+ and 6.1.1+ are fine)
- geoip2 >= 5.0, < 6
- requests >= 2.33.0, < 3

**Optional:**
- `django-axes >= 8.3.1, < 10` — login attempt tracking and lockout; without it axes features are silently disabled
- `django-import-export >= 4.4.6, < 5` (with `tablib >= 3.10.0`; 4.4.6 closes GHSA-8xvj-4m4r-g62h, GHSA-fcgw-hjjv-4rh6 and GHSA-jxgg-j4fr-4v6r) — admin import/export for blocked emails/domains; without it those buttons are hidden
- `django-unfold >= 0.90, < 1` — admin UI theme; without it falls back to standard Django admin (0.100+ needs Python >= 3.12)
- `redis >= 7.4.0, < 9` — for Django's Redis cache backend (`pip install nai-security[redis]`, included in `[all]`)
- `celery >= 5.6.0, < 6` — background tasks (auto-block processing, sync, reports); without it tasks are no-ops (`pip install nai-security[celery]`)
- `cryptography >= 50` (50.0.0 fixes GHSA-g6cj-pr64-35w5; 49.0.0 fixes GHSA-jwv3-5hgf-82ww and GHSA-m2h6-j472-rp4c) — ML-DSA-65 (post-quantum) signatures on sealed security logs (`pip install nai-security[pq]`); without it, seals can only use HMAC-SHA256
- `dnspython >= 2.9.2, < 3` (2.9.2 fixes GHSA-vvf4-9x63-8xvv; 2.9.0 fixes GHSA-45c3-73f7-pv4m) — the optional MX-record check on signup domains (`pip install nai-security[dns]`)
- `publicsuffixlist >= 1.0.2` — counts signups per registrable domain, so random subdomains share one limit (`pip install nai-security[psl]`); without it the exact domain is counted
- `pyjwt >= 2.15.1, < 3` (MIT) and `cryptography >= 50` — checks Cloudflare Access tokens for private pages (`pip install nai-security[access]`)
- `altcha >= 2.5.0, < 3` (MIT, no dependencies of its own) — the self-hosted ALTCHA CAPTCHA provider (`pip install nai-security[altcha]`)

## Signup Protection

Signup bots rotate IPs, so per-IP limits never trip. These helpers count what the bots share instead. Your
signup code calls them; nothing here renders a widget or reads your forms. Every toggle is in **Security
Settings → Signup Protection** or **CAPTCHA and Email Domains** and starts off.

```python
from nai_security.signup import (
    VelocityDecision,
    captcha_required,
    check_signup_velocity,
    is_undeliverable_domain,
    record_signup_attempt,
    verify_captcha,
)

decision = check_signup_velocity(email, ip)  # ALLOW / CAPTCHA / BLOCK; reads counters only
if captcha_required(decision):  # captcha_enabled + captcha_mode (always | on_velocity)
    result = verify_captcha(token, ip)  # CaptchaResult(success, error_codes, unavailable, misconfigured)
record_signup_attempt(email, ip, success=created)  # once per attempt, refused ones included
```

- **Velocity** (`signup_velocity_*`): a global limit across all IPs and a per-email-domain limit, both on a
  sliding window. With `pip install nai-security[psl]` the domain limit counts the registrable domain, so
  `x1.evil.io` and `x2.evil.io` share the `evil.io` counter; without it the exact domain is counted. The domain
  allowlist (Gmail, Outlook, …) is never domain-limited or blocked. A tripped attempt logs `SIGNUP_VELOCITY`
  (domain only, never the address); it does not count toward the IP auto-blocker, because it is written for
  every IP while a limit is tripped. An alert goes out once per window. With `signup_auto_block_domain` the
  domain lands in Blocked Domains as `spam`, but only once `signup_auto_block_min_ips` (default 3) different IPs
  tripped it, so one office behind one address is never blocked. `include_subdomains` is set only when `[psl]`
  identified the registrable domain; without it, or when the domain is itself a public suffix (`co.uk`), only
  that exact domain is blocked.
- **CAPTCHA**: Cloudflare Turnstile siteverify with `NAI_SECURITY_TURNSTILE_SECRET_KEY` from settings (never the
  database), a timeout (`NAI_SECURITY_CAPTCHA_TIMEOUT`) and `NAI_SECURITY_CAPTCHA_RETRIES` retries only on network errors, 5xx and
  `internal-error`, under one idempotency key. A visitor's failure logs `CAPTCHA_FAIL` and counts toward the IP
  auto-blocker. A provider outage fails closed unless `captcha_fail_open`. Our own configuration errors (missing
  or invalid secret, `bad-request`, an HTTP 4xx, a provider that raises) always fail closed, are logged as errors
  and are never logged as `CAPTCHA_FAIL`. `NAI_SECURITY_CAPTCHA_HOSTNAMES` (exact match, empty =
  any site) limits which sites' tokens count; `NAI_SECURITY_CAPTCHA_PROVIDER=turnstile`, `altcha`, or a
  dotted path to your own class with a `verify(token, ip)` method.
- **ALTCHA** (`NAI_SECURITY_CAPTCHA_PROVIDER=altcha`, `pip install nai-security[altcha]`): a self-hosted
  proof-of-work CAPTCHA, so no visitor data leaves your server and signups keep working when Cloudflare is down.
  Your frontend renders the [ALTCHA widget](https://github.com/altcha-org/altcha) (npm `altcha` 3.x, MIT; serve
  its JS yourself) pointed at `GET /security/altcha/challenge/` (`nai_security.urls`), which hands out signed
  puzzles; the widget solves one in the browser and posts it in the `altcha` field, and your form passes that to
  `verify_captcha` exactly as for Turnstile. Each solved puzzle is accepted once; the signing key is derived from
  `SECRET_KEY`, so there is no extra secret. `altcha_cost` (default 5000) and `altcha_expire_minutes` (10) are in
  the admin. Proof of work makes abuse expensive rather than impossible, so Turnstile stays the stronger default.
- **Domains**: a Blocked Domains row matches that exact domain; tick `include_subdomains` to block every subdomain
  too (existing rows keep exact matching). `reject_reserved_domains` makes `BlockedDomain.is_domain_blocked` refuse
  `example.com/.net/.org` and anything under `.test`, `.example`, `.invalid`, `.localhost` (RFC 2606/6761).
  `mx_check_enabled` also refuses domains with no mail server or a Null MX (RFC 7505); it needs
  `pip install nai-security[dns]`, caches for `NAI_SECURITY_MX_CACHE_SECONDS` and lets the address through on a
  DNS timeout (`NAI_SECURITY_MX_TIMEOUT`).

## Automated Account Response

Accounts are scored at signup, at every login and by a periodic sweep, then alerted on or locked. Turn it on
in **Security Settings → Automated Account Response**; it starts in **dry-run**, which records and notifies
what would happen and changes nothing.

- **Signals** (`NAI_SECURITY_RISK_SIGNALS` lists the dotted paths, each a function
  `(context) -> (points, reason) | None`; `NAI_SECURITY_RISK_POINTS` is a JSON object that must hold all 8 point
  names): email domain blocked, domain cannot receive mail (more if the account is verified anyway), signed up during a
  domain velocity trip, logins from `risk_country_count` countries in `risk_country_hours`, suspicious logins (each, up
  to a cap), CAPTCHA failures from the signup IP.
- **Actions**: from `risk_alert_score` (40) an `ACCOUNT_FLAGGED` log and a notification; from `risk_lock_score`
  (80) `is_active=False`, the sessions recorded in Login History deleted, and `ACCOUNT_AUTO_LOCKED`. Both scores
  must be at least 1. Django's `ModelBackend` rejects an inactive user on their next request, so session logins
  end. Token auth, or `AllowAllUsersModelBackend`, does not check `is_active`: revoke those in an
  `account_flagged` receiver (below). Every decision is an `AutomatedAction` row; select it in the admin and run
  **Revert** to re-activate the account (who and when are recorded). Nothing is ever deleted.
- **Guardrails**: staff, superusers, any active `WhitelistedUser` and accounts your
  `NAI_SECURITY_PROTECTED_ACCOUNT_CHECK` (a dotted path, e.g. to a paying-user check; empty = none) returns True for are only ever
  alerted on; so is an account a person reverted before. Custom user models without `is_staff` or
  `is_superuser` work; without `date_joined` or `is_active` the sweep and the unverified expiry return
  `no-date_joined` / `no-is_active` and do nothing, without `is_active` a lock becomes an alert, and an expiry
  run the breaker stops returns `paused`.
  More than `auto_lock_limit` locks and expiries in
  `auto_lock_window_minutes` trips the circuit breaker: alerts only and `AUTO_RESPONSE_TRIPPED`. A row lock on
  the settings makes concurrent workers count one at a time. To resume, select the Security Settings row and run
  the admin action **Reset auto-response circuit breaker**; `auto_response_tripped` is read-only in the form.
- **Notifications**: they bypass `notify_on_auto_block`. Locks, the breaker trip and the expiry summary are sent
  with `send_alert(..., critical=True)` and are never capped. Other alerts share `NAI_SECURITY_ALERTS_PER_HOUR`;
  the first one over the cap is replaced by a single notice. A missing channel is logged and flagged by
  `check --deploy` (W019).
- **Sweep** (`security.sweep_account_risk`): re-scores recent accounts; an account that fails to score is
  logged and skipped, and the sweep goes on.
- **Unverified expiry** (`unverified_expiry_*`): accounts with no verified email and no social login after 72 h
  are deactivated. Verification comes from django-allauth, or `NAI_SECURITY_EMAIL_VERIFIED_CHECK` (a dotted path; empty = use allauth).
  With the setting, each run calls the predicate for every old active account not yet handled (the batch limits
  expiries, not accounts scanned): keep it cheap, or use allauth, which is filtered in SQL.

With django-allauth, every allauth signup (social ones included) is scored automatically on `user_signed_up`.
The signup checks are yours to call. Put them in a form named by `ACCOUNT_SIGNUP_FORM_CLASS`: allauth makes
every signup form inherit that class, and no other form, so the checks run on the signup page, headless
`POST /_allauth/<client>/v1/auth/signup`, passkey signup and the social signup form. Do not put them in an
adapter's `clean_email`: allauth also calls it for password resets and for the email a social provider
returns, so a reset would be refused and a social email silently dropped. `context.request` needs allauth's
`AccountMiddleware`, which allauth requires anyway.

```python
# myapp/forms.py, with ACCOUNT_SIGNUP_FORM_CLASS = "myapp.forms.SignupChecks" in settings.py
from allauth.core import context
from django import forms

from nai_security.models import BlockedDomain, BlockedEmail
from nai_security.signup import (
    VelocityDecision,
    captcha_required,
    check_signup_velocity,
    record_signup_attempt,
    verify_captcha,
)
from nai_security.utils import get_client_ip

TOKEN_FIELD = "cf-turnstile-response"  # the Turnstile widget's field; headless clients send it in the JSON body


class SignupChecks(forms.Form):
    """allauth makes every signup form inherit this class, and no other form."""

    def clean(self):
        cleaned_data = super().clean()
        if self.errors:  # an invalid form must not spend the single-use CAPTCHA token
            return cleaned_data
        email = cleaned_data.get("email") or ""
        ip = get_client_ip(context.request)
        decision = check_signup_velocity(email, ip)
        refused = decision == VelocityDecision.BLOCK or BlockedEmail.is_email_blocked(email)
        refused = refused or BlockedDomain.is_domain_blocked(email)
        if not refused and captcha_required(decision):
            refused = not verify_captcha(str(self.data.get(TOKEN_FIELD, "")), ip).success
        if refused:
            record_signup_attempt(email, ip, success=False)
            raise forms.ValidationError("We could not create an account with this email address.")
        return cleaned_data

    def signup(self, request, user):
        record_signup_attempt(self.cleaned_data.get("email") or "", get_client_ip(request), success=True)
```

- **Headless:** the client sends the Turnstile token in the JSON body under `cf-turnstile-response` (ALTCHA:
  under `altcha`, after fetching and solving a puzzle from `/security/altcha/challenge/`).
- **ALTCHA widget:** `<script type="module" src="/static/altcha/altcha.min.js"></script>` (your own copy) and
  `<altcha-widget challenge="/security/altcha/challenge/"></altcha-widget>` inside the signup form.
- **Social:** with `SOCIALACCOUNT_AUTO_SIGNUP = True` (allauth's default) a social signup whose email is free
  skips the form, so these checks do not run for it; only the risk score does. Set it to `False` to send every
  social signup through the form, and render the widget there too when CAPTCHA is on.
- **Tests:** `tests/allauth/` runs this exact code against allauth; see [Testing](#testing).

A receiver that revokes your own tokens:

```python
# myapp/receivers.py (import it from AppConfig.ready)
from django.dispatch import receiver

from nai_security.response import account_flagged


@receiver(account_flagged)
def revoke_tokens(sender, user, score, reasons, action, dry_run, **kwargs):
    if action in ("lock", "expire") and not dry_run:
        ApiToken.objects.filter(user=user).update(revoked=True)  # your own token model
```

Without allauth, call `nai_security.response.evaluate_account(user, ip, source="signup")` after creating the account.

## AI Attack Agents

On by default from 4.0.0, in the *AI Attack Agents* admin fieldset:

- `agentic_detection_enabled`: refuse a request carrying an attack agent's marks (its user agent, a probe string in
  the URL, its own header, an unsigned `alg:none` token) and log `AGENTIC_ATTACK`.
- `agentic_auto_block`: also block that IP at once. It also blocks an IP that read the site through an AI coding
  assistant (Claude Code, Qwen Code, Kimi, opencode, Agent Zero) and then sent a request nai-security refuses as
  hostile within the hour. A reader on its own is never logged or blocked.
- `rotating_probe_ips` (off at `0`): alert when that many different IPs probe login, admin, account, checkout or
  upload paths within `rotating_probe_window_minutes`, a few requests each, as agents behind rotating residential
  proxies do. Behind a CDN, set `NAI_SECURITY_TRUST_PROXY_HEADERS` first, or every request looks like one IP, and
  whitelist uptime monitors that hit `/login`.

Agents also probe MCP servers, model APIs and WSUS. If your site serves none of them, add these to `honeypot_paths`:

```
/mcp
/sse
/api/tags
/v1/models
/hermes-results/
/ApiRemoting30/
/ServerSyncWebService/
/ReportingWebService/
```

Indicators come from [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
(MIT) and are refreshed with each release.

## Private Pages and Cloudflare

Off until you fill it in, under **Security Settings → Cloudflare: Private Pages and Origin**:

- **Private pages:** list your admin, API docs and schema paths. Only people signed in through your Cloudflare Access team
  can open them. The server checks the signed token itself, so a request sent straight to it is refused too.
- **Cloudflare only:** refuse every request that did not come through your own Cloudflare zone.
- **Check it from outside:** `python manage.py check_endpoints https://example.com --private /docs/ --public /health/`
  fails when a private page is open or a public one is not.

Setup, step by step: [Configuration → Cloudflare](https://nematiai.github.io/nai-security/Configuration/#cloudflare-private-pages-and-origin).

## Axes Integration

Enable brute-force protection with dynamic settings controlled from the admin panel:

```python
# settings.py
INSTALLED_APPS = [
    ...
    "axes",
    "nai_security",
]

AXES_HANDLER = 'nai_security.handlers.axes_integration.DynamicAxesHandler'

AUTHENTICATION_BACKENDS = [
    'axes.backends.AxesStandaloneBackend',
    'django.contrib.auth.backends.ModelBackend',
]
```

This gives you admin-configurable control over:

| Setting | Description |
|---------|-------------|
| **Max login attempts** | Failed attempts before lockout (default: 5) |
| **Cooloff time** | Minutes before locked accounts auto-unlock (0 = permanent) |
| **Attempt expiry** | Each failed attempt expires independently — requires cooloff > 0 |

All changes take effect immediately — no server restart required.

> **Validation:** Enabling attempt expiry with cooloff set to 0 will raise a validation error in the admin panel.

### Whitelist bypass

`DynamicAxesHandler` short-circuits all axes checks (`is_allowed`, `is_locked`, `user_login_failed`) when the request matches **any** active whitelist:

- The client IP (`REMOTE_ADDR`, or the `X-Forwarded-For` entry `NAI_SECURITY_TRUST_PROXY_HEADERS` hops from the right) appears in `WhitelistedIP` — bypass works even when the request has no credentials (e.g. `GET /login/`).
- The login username/email resolves to a user with an active `WhitelistedUser` row whose `exemption_type` **covers lockout** — `lockout` or `all`. A row scoped to `rate_limit`, `ip_block` or `geo_block` controls middleware-level bypasses only and does **not** disable brute-force lockout.
- Username lookup tolerates `USERNAME_FIELD='username'` deployments where the login form posts an email — falls back to `email__iexact` automatically.

When a whitelisted request fails authentication, no `AccessAttempt` row is recorded — the table stays clean for whitelisted admins.

## Management Commands

```bash
# Download GeoIP database (checksum-verified, exits non-zero on failure).
# With NAI_SECURITY_MAXMIND_ACCOUNT_ID + _LICENSE_KEY it fetches from MaxMind.
# It writes to --output, else GEOIP_PATH (ASN: NAI_SECURITY_GEOIP_ASN_PATH); with neither set it stops.
# Without MaxMind keys it fetches --release, else NAI_SECURITY_GEOIP_RELEASE, from the mirror.
python manage.py download_geoip
python manage.py download_geoip --edition ASN
python manage.py download_geoip --release 2026.10.01 --sha256 <digest>

# Sync disposable email domains and bad bot lists
python manage.py sync_security_lists
python manage.py sync_security_lists --domains-only
python manage.py sync_security_lists --bots-only
```

## Celery Tasks

```python
from celery.schedules import crontab

CELERY_BEAT_SCHEDULE = {
    'security-auto-blocks': {
        'task': 'security.process_auto_blocks',
        'schedule': crontab(minute='*/5'),
    },
    'security-cleanup-expired': {
        'task': 'security.cleanup_expired_blocks',
        'schedule': crontab(minute=0, hour='*'),
    },
    'security-cleanup-logs': {
        'task': 'security.cleanup_security_logs',
        'schedule': crontab(minute=30, hour=3),
    },
    'security-sync-lists': {  # daily (drop day_of_week) when a feed is on
        'task': 'security.sync_security_lists',
        'schedule': crontab(minute=0, hour=0, day_of_week=0),
    },
    'security-daily-report': {
        'task': 'security.generate_security_report',
        'schedule': crontab(minute=0, hour=6),
    },
    'security-flush-block-counts': {
        'task': 'security.flush_block_counts',
        'schedule': crontab(minute='*/15'),
    },
    'security-expire-unverified': {  # only with unverified_expiry_enabled
        'task': 'security.expire_unverified_accounts',
        'schedule': crontab(minute=10),
    },
    'security-sweep-account-risk': {  # only with auto_response_enabled
        'task': 'security.sweep_account_risk',
        'schedule': crontab(minute='*/15'),
    },
}
```

## Models

| Model | Description |
|-------|-------------|
| `BlockedIP` | Blocked IP addresses |
| `BlockedNetwork` | Blocked CIDR ranges (manual, IPv6 auto-blocks, Spamhaus, Tor) |
| `CrawlerRange` | Published IP ranges of verified crawlers |
| `BlockedCountry` | Blocked countries |
| `AllowedCountry` | Allowed countries (whitelist mode) — an empty list denies every country |
| `BlockedEmail` | Blocked email addresses (helpers for signup/login in **your** app — not request middleware) |
| `BlockedDomain` | Blocked email domains (helpers for signup/login in **your** app — not request middleware) |
| `BlockedUserAgent` | Blocked user agents |
| `WhitelistedIP` | IPs that bypass all checks |
| `WhitelistedUser` | Users exempted from security checks (see exemption types below) |
| `RateLimitRule` | Path-prefix rate limits, enforced by `RateLimitLoggingMiddleware` (429). Per-view limits stay with django-ratelimit |
| `LoginHistory` | User login tracking |
| `SecurityLog` | Security event logs |
| `SecurityLogSeal` | Signed checkpoints of the security log |
| `SecuritySettings` | Global settings (singleton) |
| `AutomatedAction` | Every automated account decision (alert, lock, expiry, dry-run), revertible from the admin |

## User Exemptions (WhitelistedUser)

Exempt specific users from security checks via the admin panel or ORM:

| Exemption Type | Bypasses |
|---------------|----------|
| `all` | Entire security middleware — IP, country, user-agent — and django-axes lockout |
| `lockout` | django-axes login lockout only |
| `ip_block` | IP blocking only |
| `geo_block` | Country/geo blocking only |
| `rate_limit` | `RateLimitRule` enforcement and rate limit logging |

Exemptions support optional expiration (`expires_at`) and can be toggled via `is_active`.

> **Axes lockout note:** a `WhitelistedUser` row exempts the user from django-axes lockout only when its `exemption_type` is `lockout` or `all`. `rate_limit`, `ip_block` and `geo_block` affect the `SecurityMiddleware` checks only. Changed in `2.1.0` — see [Axes Integration → Whitelist bypass](#whitelist-bypass).

## Upgrading

Each version's upgrade notes — breaking changes, migrations, settings to review — have their own
page in [`wiki/upgrading/`](https://github.com/nematiai/nai-security/tree/production/wiki/upgrading),
listed in [`wiki/Upgrading.md`](https://github.com/nematiai/nai-security/blob/production/wiki/Upgrading.md)
and published at [Upgrading](https://nematiai.github.io/nai-security/Upgrading/). Read them before every upgrade.

**4.0.0: AI attack agent detection is on after `migrate`.** Untick `agentic_auto_block` to refuse without blocking, or
`agentic_detection_enabled` to turn it off. See [AI Attack Agents](#ai-attack-agents).

**From 3.0.0, every setting is required.** A missing key stops Django at startup; see
[Configuration](#configuration-required), and [3.0.0](https://github.com/nematiai/nai-security/blob/production/wiki/upgrading/3.0.0.md)
has the checklist.

## Testing

```bash
uv sync --all-extras
make test
make test-floors   # Python 3.11 at the lowest declared versions
PYTHONPATH=. uv run pytest --cov=nai_security --cov-report=term-missing
uv run pip-audit
```

`make test` also runs `tests/allauth/` against django-allauth (in the `dev` extra) with its own settings;
the plain `pytest` run skips it. To run it alone:

```bash
PYTHONPATH=. uv run pytest --ds=tests.allauth.settings tests/allauth
```

## License

MIT License

## Author

Ali Nemati - [NEMATI AI](https://nemati.ai)
