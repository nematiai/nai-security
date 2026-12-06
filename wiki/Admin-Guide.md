# Admin Guide

After install + migrate, these models appear in Django admin.

## SecuritySettings (start here)

Singleton row controlling global toggles and thresholds:

- IP / country / UA blocking on/off
- Path blocking on/off (dotfiles and leak paths — `/.git`, `/.env`, `/server-status`)
- Auto-block thresholds and durations
- Opt-in instant blocks, each for the auto-block duration and never for a whitelisted or loopback IP:
  `auto_block_path_probe` (first request to a leak path) and `auto_block_spray_usernames` (one IP failing
  logins for that many different usernames within `auto_block_spray_window_minutes`; counted in the
  Django cache, so use Redis when running several workers). A request another page made the browser send
  (`Sec-Fetch-Site` other than `none` for a probe, `cross-site`/`same-site` for a login) never triggers a block.
  Set the proxy settings first: behind a proxy whose headers are not trusted, every client looks like the
  proxy's address, and one probe blocks the whole site
- Escalating bans (`auto_block_escalation_factor`, `auto_block_max_duration_hours`), Turnstile challenge
  instead of a 403 for auto-blocks, push to Cloudflare
- **Feeds**: Spamhaus DROP, Tor exits, AI crawlers by purpose, verified crawler ranges
- **Login attacks**: credential stuffing, leaked passwords, hosting networks
- **Honeypots**: decoy paths, hidden form field
- Suspicious login alerts (email / Telegram, see [[Configuration]])
- List sync options
- Axes login attempt / cooloff / attempt expiry
- **Signup Protection**: signup velocity limits (global and per email domain), the domain allowlist, the action
  on a trip, and the domain auto-block with its minimum IP count. See [[Signup-Protection]]
- **CAPTCHA and Email Domains**: `captcha_enabled`, `captcha_mode`, `captcha_fail_open`,
  `reject_reserved_domains`, `mx_check_enabled`
- **Automated Account Response**: on/off and dry-run, alert and lock scores, country signal, sweep window,
  circuit breaker, unverified-account expiry. See [[Automated-Account-Response]]

Every signup and response toggle starts off, and the response starts in dry-run. Signup checks take effect
only where your signup code calls them.

Open this first and enable only what you need.

**Action: Reset auto-response circuit breaker.** `auto_response_tripped` and `auto_response_tripped_at` are
read-only. When the breaker has tripped, select the row in the Security Settings list and run this action to
resume automated locks and expiries. It needs the change permission and is recorded in the admin history.

## Block / allow lists

| Model | Purpose |
|-------|---------|
| `BlockedIP` | Deny specific IPs (optional expiry) |
| `BlockedNetwork` | Deny CIDR ranges; also holds IPv6 `/64` auto-blocks and feed rows |
| `WhitelistedIP` | Always allow IP (bypass middleware + axes) |
| `BlockedCountry` | Deny countries |
| `AllowedCountry` | Allow-only country list (allowlist mode) |
| `BlockedEmail` | Block exact emails |
| `BlockedDomain` | Block email domains. A row matches that exact domain; tick `include_subdomains` to block every subdomain too. Signup velocity auto-blocks land here as `spam` |
| `BlockedUserAgent` | Block UA exact / contains / regex |

The **Blocks** column of Blocked User Agents and Rate Limit Rules shows the count saved in the database plus
the hits still buffered in the cache, so it is current between `security.flush_block_counts` runs. It sorts by
the saved count.

## Monitoring

| Model | Purpose |
|-------|---------|
| `SecurityLog` | Security events (blocks, rate limits, auto-blocks, signup and account events) |
| `LoginHistory` | Per-login history + suspicious flags |
| `AutomatedAction` | Automated account decisions; see *Automated Actions* below |

These are typically read-only in admin. **Dashboard:** `/admin/nai_security/securitylog/dashboard/` — events in
the last 24 h and 14 days, top IPs and countries, active blocks, last log seal.

## Automated Actions

Every automated account decision (alert, lock, unverified expiry, dry-run or real) is an `AutomatedAction` row:
user, action, score, reasons, source, time. The page is read-only, and rows cannot be added or deleted.

**Action: Revert: re-activate the account.** Sets `is_active=True` on the selected locked or expired accounts
and records who reverted and when (`reverted_by`, `reverted_at`). Alerts, dry-run rows and rows already
reverted are skipped. A reverted account is only ever alerted on afterwards. See [[Automated-Account-Response]].

## Rate limits

`RateLimitRule` rows are enforced by `RateLimitLoggingMiddleware`: a request past the limit gets a **429**. Limits count per client IP (an IPv6 `/64` is one client), per signed-in user (`key_by=user`, anonymous falls back to the IP) or per header value such as an API key (`key_by=header`, stored hashed), over a fixed window or a sliding one (`sliding_window`). The 429 carries `Retry-After` and `X-RateLimit-*`. The longest matching path prefix wins, and django-ratelimit's per-view decorators are unaffected.

## Import / export

If `django-import-export` is installed, blocked email/domain admins expose import/export actions. Domain
import and export carry `include_subdomains`.

## Unfold theme

If `django-unfold` is installed and configured as your admin theme, nai-security admin classes integrate with it. Without Unfold, standard Django admin is used.

Next: [[Whitelisting]] · [[Axes-Integration]]
