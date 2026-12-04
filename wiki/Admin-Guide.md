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
- Suspicious login alerts
- List sync options
- Axes login attempt / cooloff / attempt expiry

Open this first and enable only what you need.

## Block / allow lists

| Model | Purpose |
|-------|---------|
| `BlockedIP` | Deny specific IPs (optional expiry) |
| `WhitelistedIP` | Always allow IP (bypass middleware + axes) |
| `BlockedCountry` | Deny countries |
| `AllowedCountry` | Allow-only country list (allowlist mode) |
| `BlockedEmail` | Block exact emails |
| `BlockedDomain` | Block email domains |
| `BlockedUserAgent` | Block UA exact / contains / regex |

## Monitoring

| Model | Purpose |
|-------|---------|
| `SecurityLog` | Security events (blocks, rate limits, auto-blocks) |
| `LoginHistory` | Per-login history + suspicious flags |

These are typically read-only in admin.

## Rate limits

`RateLimitRule` rows are enforced by `RateLimitLoggingMiddleware`: a request past the limit gets a **429**. Limits are per client IP over a fixed window, the longest matching path prefix wins, and django-ratelimit's per-view decorators are unaffected.

## Import / export

If `django-import-export` is installed, blocked email/domain admins expose import/export actions.

## Unfold theme

If `django-unfold` is installed and configured as your admin theme, nai-security admin classes integrate with it. Without Unfold, standard Django admin is used.

Next: [[Whitelisting]] · [[Axes-Integration]]
