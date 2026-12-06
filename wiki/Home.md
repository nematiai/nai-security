# NAI Security Wiki

Django security package: IP, network, country, email and user-agent blocking, rate limits, honeypots, login-attack detection and django-axes lockout.

**Docs:** https://nematiai.github.io/nai-security/  
**PyPI:** https://pypi.org/project/nai-security/  
**Current release:** `2.4.0`  
**Repo:** https://github.com/nematiai/nai-security  
**NEMATI AI:** https://nemati.ai

**Upgrading from 2.3?** Read [[2.4.0]] first: five changes apply on upgrade (fail-soft cache, atomic counters,
IPv6 `/64` grouping, alerts now sent, 429 headers), and every new defence stays off until you configure it.

## Quick links

| Page | What you learn |
|------|----------------|
| [[Installation]] | Install, apps, middleware, migrate, GeoIP |
| [[Configuration]] | Settings, cache/redis, exempt paths, and the opt-in defences: networks, feeds, crawlers, honeypots, challenge, edge, alerts, CSP reports, `security.txt` |
| [[Admin-Guide]] | What to manage in Django admin, and the security dashboard |
| [[Signup-Protection]] | Signup velocity limits across IPs, server-side CAPTCHA, reserved and mail-less domains |
| [[Automated-Account-Response]] | Risk scoring at signup, login and on a sweep; alerts and reversible locks behind guardrails |
| [[Axes-Integration]] | Brute-force lockout via admin |
| [[Whitelisting]] | IP + user exemptions |
| [[Management-Commands]] | `download_geoip` (MaxMind country / ASN), `sync_security_lists` |
| [[Celery-Tasks]] | Optional background jobs: auto-blocks, feed sync, Cloudflare edge push, reports, account sweep and expiry |
| [[Upgrading]] | Notes per release, starting with [[2.4.0]] |

## 5-minute setup

```bash
pip install "nai-security[all]"
```

Every setting is required: copy the `.env` block from the README (*Configuration (required)*), then:

```python
# settings.py
from nai_security.conf import from_environ

globals().update(from_environ())  # every NAI_SECURITY_* key and GEOIP_PATH, from .env

INSTALLED_APPS = [
    # ...
    "nai_security",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",  # required before
    "django.contrib.messages.middleware.MessageMiddleware",
    "nai_security.middleware.SecurityMiddleware",  # after auth
    "nai_security.middleware.RateLimitLoggingMiddleware",  # optional, enforces RateLimitRule limits
]
```

```bash
python manage.py migrate
python manage.py download_geoip  # MaxMind with NAI_SECURITY_MAXMIND_ACCOUNT_ID + _LICENSE_KEY; without them, a deprecated mirror
```

Restart the web and Celery workers after `download_geoip`; a running worker keeps the database it opened. Then
open Django admin → **Security Settings** and enable the checks you need.

## What this package does

- Blocks requests by IP, CIDR network, country and user-agent; IPv6 blocks cover the `/64`; opt-in Spamhaus DROP
  and Tor exit feeds behind a feed guard
- Blocks emails and domains (signup / validation helpers + admin lists); a domain row can cover its subdomains
- [[Signup-Protection]]: signup velocity limits that ignore the client IP (global and per email domain), server-side
  CAPTCHA (Turnstile), reserved and mail-less domain checks
- [[Automated-Account-Response]]: risk scoring at signup, login and on a sweep; alerts and reversible locks, dry-run
  by default, protected accounts and a circuit breaker; unverified-account expiry
- Enforces admin-set rate limits per IP, user or API key, fixed or sliding window, with `Retry-After`;
  django-ratelimit's per-view decorators keep working beside it
- Auto-blocks noisy IPs and countries, with optional escalating ban length and a Turnstile challenge instead of a 403
- Blocks scanner probes for dotfiles and leak paths (`/.git`, `/.env`, `/server-status`); honeypot decoy paths and a
  hidden form field
- Blocks AI crawlers by purpose (training / search / assistant); catches fake Googlebot, Bingbot, GPTBot and ClaudeBot
  by their published IP ranges; optional hosting-network rules (GeoLite2-ASN)
- Tracks login history; detects credential stuffing; checks passwords against Have I Been Pwned
- Matches injection signatures (log-only by default); opt-in scan of our own responses for leaks
- Sends auto-block alerts by email and Telegram; admin security dashboard; CSP report endpoint; `security.txt`;
  blocks pushed to Cloudflare
- Tamper-evident security log: signed seals, ML-DSA-65 (post-quantum) or HMAC-SHA256
- Deploy checks `W011`–`W027`: quantum-vulnerable JWT signing, weak CSP, `security.txt`, Celery pickle, legacy cookie
  salt, staff without MFA, no custom 500 page, CAPTCHA without a secret, alerts with no channel, MX check without
  dnspython, unimportable account hooks, expiry with no verification source, request limits off, a weak first
  password hasher, SameSite `None` cookies, `USE_X_FORWARDED_HOST` without a trusted proxy, ALTCHA without its package
- Optional django-axes handler with admin-controlled limits

## Support matrix (2.4.0)

**Python:** 3.11–3.14 · **Django:** 5.2 (5.2.18+), 6.0 (6.0.8+), 6.1 (6.1.1+)  
**Required:** Django >= 5.2.18, < 7 (not 6.0–6.0.7, 6.1.0) · geoip2 >= 5.0, < 6 · requests >= 2.33.0, < 3

**Optional extras:** `axes`, `import-export`, `unfold`, `redis`, `celery`, `pq`, `dns`, `psl` (`all` = axes, import-export, unfold,
redis) — see [[Installation]].  
**Dev extra:** pytest, pytest-django, pytest-cov, pytest-randomly, mypy, ruff, pip-audit, mutmut, build, twine.
