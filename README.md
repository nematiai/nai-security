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
- **Injection Signatures** - Match requests against SQLi, NoSQL, GraphQL, LDAP, XPath, SSTI, XXE and HQL patterns across query string, form body, cookies, User-Agent and Referer. **Log-only by default**
- **Passive Response Scan** - Opt-in inspection of *our own* responses for internal IPs, database errors, stack traces, key material, secrets in HTML comments and missing security headers
- **Deploy Checks** - `manage.py check --deploy` flags exposure Django's own checks miss (dangerous routes, default admin prefix, Django-served static, `ALLOWED_HOSTS = ['*']`, open CORS, an unset/bogus proxy count, an unreadable GeoIP database, a `robots.txt` that maps your secrets)
- **Path Blocking** - Reject scanner probes for dotfiles (`/.git`, `/.env`, `/.ssh`), leak paths (`/server-status`, `/phpinfo`) and leftover files by extension (`.bak`, `.sql`, `.log`, `.php`), keeping `/.well-known/` reachable
- **Rate Limiting** - Enforces admin-configured `RateLimitRule` path limits per IP, user or API key, fixed or sliding window, with `Retry-After`
- **Network Blocks & Feeds** - CIDR blocks, IPv6 `/64` grouping, opt-in Spamhaus DROP and Tor exit lists behind a feed guard
- **Crawler Checks** - AI crawlers blocked by purpose (training / search / assistant), fake Googlebot/Bingbot/GPTBot/ClaudeBot caught by published IP ranges
- **Login Attacks** - Credential-stuffing detection, Have I Been Pwned password check, hosting-network flags (GeoLite2-ASN)
- **Honeypots** - Decoy paths and a hidden form field
- **Challenge & Edge** - Turnstile challenge for auto-blocked visitors; blocks pushed to Cloudflare
- **Alerts & Dashboard** - Email / Telegram alerts, admin security dashboard, CSP report endpoint, `security.txt`
- **Login History** - Track user logins with anomaly detection
- **Auto-Blocking** - Automatically block IPs/countries based on attack patterns, with optional escalating ban length
- **Security Logs** - Comprehensive logging of all security events
- **Axes Integration** - Dynamic login attempt limits, cooloff time, and per-attempt expiry via admin panel (requires django-axes >= 8.3)
- **Whitelisted Users** - Exempt specific users from security checks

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

Or install from GitHub:

```bash
pip install git+https://github.com/nematiai/nai-security.git
```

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
`NAI_SECURITY_PASSIVE_MAX_BYTES` (default 65536). It never blocks and never edits a response.

### 3. Configure Settings

```python
GEOIP_PATH = "/path/to/GeoLite2-Country.mmdb"

# Optional: override default exempt paths (default: /health/, /ready/, /favicon.ico).
# A trailing '*' exempts a whole subtree. An exempt path skips EVERY check.
NAI_SECURITY_EXEMPT_PATHS = ["/health/", "/health", "/ready/", "/ready", "/favicon.ico"]

# The NUMBER of reverse proxies in front of this app, not a boolean. One nginx = 1,
# nginx behind Cloudflare = 2. Default 0 ignores X-Forwarded-For so clients cannot
# spoof their IP. X-Real-IP is never trusted. Get the count wrong and every client
# IP is wrong -- see Configuration -> Reverse proxies, and check nai_security.W007.
NAI_SECURITY_TRUST_PROXY_HEADERS = 1

# Who may set X-Forwarded-For. Default: loopback + private ranges, which covers
# nginx/gunicorn on the same host. A proxy on a PUBLIC address (cloud LB, CDN)
# must be listed here or its clients all resolve to the proxy. Listing replaces
# the defaults. NAI_SECURITY_APPROVED_PROXIES = ["173.245.48.0/20"]
```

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
- Django >= 5.2.18, < 7
- geoip2 >= 5.0, < 6
- requests >= 2.33.0, < 3

**Optional:**
- `django-axes >= 8.3.1, < 10` — login attempt tracking and lockout; without it axes features are silently disabled
- `django-import-export >= 4.4.6, < 5` (with `tablib >= 3.10.0`; 4.4.6 closes GHSA-8xvj-4m4r-g62h, GHSA-fcgw-hjjv-4rh6 and GHSA-jxgg-j4fr-4v6r) — admin import/export for blocked emails/domains; without it those buttons are hidden
- `django-unfold >= 0.90, < 1` — admin UI theme; without it falls back to standard Django admin (0.100+ needs Python >= 3.12)
- `redis >= 7.4.0, < 9` — for Django's Redis cache backend (`pip install nai-security[redis]`, included in `[all]`)
- `celery >= 5.6.0, < 6` — background tasks (auto-block processing, sync, reports); without it tasks are no-ops (`pip install nai-security[celery]`)
- `cryptography >= 48` — ML-DSA-65 (post-quantum) signatures on sealed security logs (`pip install nai-security[pq]`); without it, seals can only use HMAC-SHA256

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

## Testing

```bash
uv sync --all-extras
make test
make test-floors   # Python 3.11 at the lowest declared versions
PYTHONPATH=. uv run pytest --cov=nai_security --cov-report=term-missing
uv run pip-audit
```

## License

MIT License

## Author

Ali Nemati - [NEMATI AI](https://nemati.ai)
