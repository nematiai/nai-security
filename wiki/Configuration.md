# Configuration

## Django settings

| Setting | Required | Description |
|---------|----------|-------------|
| `GEOIP_PATH` | Recommended | Path to the GeoLite2/GeoIP2 Country `.mmdb` **file**, or a **directory** containing `GeoLite2-Country.mmdb` |
| `NAI_SECURITY_EXEMPT_PATHS` | Optional | Paths that skip **every** middleware check. A trailing `*` exempts a subtree |
| `NAI_SECURITY_TRUST_PROXY_HEADERS` | Optional | **Number** of reverse proxies in front of the app. Default `0` — `X-Forwarded-For` ignored, so clients cannot spoof their IP |
| `NAI_SECURITY_APPROVED_PROXIES` | Optional | IPs/CIDRs allowed to set `X-Forwarded-For`. Default: loopback and private ranges only. Required if your proxy has a **public** address |
| `NAI_SECURITY_PASSIVE_MAX_BYTES` | Optional | Bytes of each response body `PassiveScanMiddleware` reads. Default `65536` |
| `NAI_SECURITY_GEOIP_RELEASE` | Optional | Release tag `download_geoip` fetches. Default is the tag pinned in the command |
| `NAI_SECURITY_GEOIP_SHA256` | Optional | Expected SHA-256 of that release's `.mmdb`. Required for any non-default release |
| `NAI_SECURITY_MAXMIND_ACCOUNT_ID`, `NAI_SECURITY_MAXMIND_LICENSE_KEY` | Recommended | Free GeoLite account. `download_geoip` then fetches from MaxMind and checks its published SHA-256; required for `--edition ASN` |
| `NAI_SECURITY_GEOIP_ASN_PATH` | Optional | GeoLite2-ASN `.mmdb`. Default: `GeoLite2-ASN.mmdb` beside the country database |
| `NAI_SECURITY_HOSTING_ASNS` | Optional | List of ASNs counted as hosting networks. Default: the major clouds and VPS providers |
| `NAI_SECURITY_IPV6_PREFIX` | Optional | IPv6 prefix treated as one client by rate limits and auto-blocks. Default `64`; `128` = per address |
| `NAI_SECURITY_ALERTS_PER_HOUR` | Optional | Alert cap. Default `30` |
| `NAI_SECURITY_TELEGRAM_BOT_TOKEN`, `NAI_SECURITY_TELEGRAM_CHAT_ID` | Optional | Telegram alerts, with `telegram_notifications` on |
| `NAI_SECURITY_TURNSTILE_SITE_KEY`, `NAI_SECURITY_TURNSTILE_SECRET_KEY` | Optional | Cloudflare Turnstile keys for `challenge_auto_blocks` |
| `NAI_SECURITY_CHALLENGE_PASS_MINUTES` | Optional | How long a solved challenge lets the IP through. Default `60` |
| `NAI_SECURITY_CLOUDFLARE_API_TOKEN` + `NAI_SECURITY_CLOUDFLARE_ZONE_ID` or `_ACCOUNT_ID` | Optional | Token with *Firewall Services: Edit*, for `push_blocks_to_edge` |
| `NAI_SECURITY_HONEYPOT_FIELD` | Optional | Hidden honeypot field name. Default `nai_hp` |
| `NAI_SECURITY_CSP_REPORTS_PER_HOUR` | Optional | CSP reports accepted per client an hour. Default `100` |
| `NAI_SECURITY_SECURITY_TXT` | Optional | RFC 9116 fields for the `security.txt` view, e.g. `{"Contact": "mailto:security@example.com", "Expires": datetime(...)}` |

### Reverse proxies

`NAI_SECURITY_TRUST_PROXY_HEADERS` is a **count**, not a switch:

| Deployment | Value |
| --- | --- |
| No proxy — gunicorn or runserver exposed directly | `0` (default) |
| One nginx / one load balancer | `1` |
| nginx behind Cloudflare | `2` |

The client sits that many hops from the **right** of `X-Forwarded-For`: each proxy appends the peer
it heard from, so the leftmost entry is whatever the client prepended. A chain shorter than the count
falls back to `REMOTE_ADDR`.

**The count alone is not a trust decision.** A forwarded chain is only honoured when `REMOTE_ADDR` —
the one address a client cannot set — is an approved proxy. Unset, `NAI_SECURITY_APPROVED_PROXIES`
approves loopback and the private ranges (`127.0.0.0/8`, `::1/128`, `10/8`, `172.16/12`, `192.168/16`,
`fc00::/7`), which covers nginx or gunicorn on the same host or network. A proxy that reaches the app
from a **public** address — a cloud load balancer, a CDN such as Cloudflare — must be listed:

```python
NAI_SECURITY_APPROVED_PROXIES = ["173.245.48.0/20", "103.21.244.0/22"]  # your CDN's ranges
```

Listing anything **replaces** the defaults, so include loopback if you also proxy locally. An entry
that is not an IP or CIDR is logged and approves nothing. If the app can be reached directly from the
internet, no part of a forwarded chain is evidence of anything — that is the case this exists for.

`X-Real-IP` is **not** read — the client sets it as easily as a proxy does.

`True` is accepted as `1`, and a digit string (`"3"`, straight out of an env var) is read. Anything
else — a negative number, `"yes"`, a list — resolves to `0` and trusts nothing, rather than raising a
500 on every request. `nai_security.W007` reports it at deploy time.

Count too low and you read a proxy's address for every client; too high and no chain ever matches, so
every client is `REMOTE_ADDR`. Either way IP blocks and whitelists apply to the wrong address.

### Exempt paths

An exempt path skips **every** check — IP, country, user-agent and path blocking — and is matched
before `SecuritySettings` is loaded. That is deliberate: it is what lets `/health/` still answer when
the database is down. It also means an exempt path is entirely unprotected, so keep the list short.

Default exempt paths:

- `/health/`
- `/ready/`
- `/favicon.ico`

Override:

```python
NAI_SECURITY_EXEMPT_PATHS = [
    "/health/",
    "/health",
    "/ready/",
    "/ready",
    "/favicon.ico",
    "/metrics/",
    "/exports/*",  # trailing * exempts the whole subtree
]
```

A trailing `*` exempts a prefix, which is the only way to exempt a parameterized route such as
`/exports/<uuid>.sql`. Prefixes anchor on `/` segments, so `/export*` covers `/export` and
`/export/2026.sql` but not `/exports-internal/.env`. Entries and request paths are both normalized
first, so `/exports/*` cannot be reached as `/exports/../.env`.

A bare `'*'` raises `ImproperlyConfigured` at startup: it exempted every request and silently
disabled the middleware. Remove the middleware instead.

## Runtime settings (admin / DB)

Most knobs live in the singleton model **SecuritySettings** (Django admin), not in `settings.py`:

- Enable/disable IP, country, user-agent and path blocking
- Auto-block thresholds / durations
- Login anomaly flags
- Sync toggles for disposable domains / bad bots
- Axes: max attempts, cooloff minutes, attempt expiry
- `log_retention_days` — how long `SecurityLog` rows are kept (default 90, `0` = forever); enforced by the `security.cleanup_security_logs` task
- `signature_detection_enabled` (default on) / `signature_blocking_enabled` (default **off**) — see Injection signatures
- `passive_scan_enabled` (default on) — gates `PassiveScanMiddleware`, which you must add to `MIDDLEWARE` yourself

Changes apply without restart (cached values are invalidated on save).

## Path blocking

`path_blocking_enabled` (**on by default**) returns 403 and logs a `PATH_BLOCK` event for any request to
a dotfile path (`/.git`, `/.env`, `/.ssh`, `/.aws`, …) or to `/server-status`, `/server-info`,
`/phpinfo`, `/wp-config.php`, `/web.config`, `/id_rsa`.

Paths are normalized before matching, so `//.git/config` and `/./.git/config` are caught too.

Also blocked by **file extension**, since none of these is a legitimate Django route:

| Group | Extensions |
| --- | --- |
| Editor / backup leftovers | `.bak` `.old` `.orig` `.save` `.swp` `.swo` `.tmp` |
| Data and key material | `.sql` `.log` `.pem` `.key` `.sqlite` `.sqlite3` `.db` |
| Scripts Django never executes | `.php` `.php5` `.phtml` `.asp` `.aspx` `.jsp` `.cgi` |

Archives (`.zip` `.tar` `.tar.gz` `.tgz` `.rar` `.7z` `.gz` `.bz2`) are blocked **only at the site
root** — `/backup.zip` is a leak, `/media/user/report.zip` is an ordinary download.

If a real route collides with one of these, list it in `NAI_SECURITY_EXEMPT_PATHS`; exempt paths are
checked before any blocking rule.
`/.well-known/` stays reachable so ACME / Let's Encrypt renewal is unaffected — but it is not a
shelter: `/.well-known/.git/config` is still blocked.

## Header stripping

`ResponseHeaderMiddleware` removes response headers that identify the stack. Opt-in:

```python
MIDDLEWARE = [
    "nai_security.middleware.ResponseHeaderMiddleware",  # first — sees the final response
    ...,
]
```

Django unwinds the response through middleware in reverse, so listing it **first** is what lets it
strip headers added by everything below it.

Default list: `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Runtime`,
`X-Generator`, `X-Drupal-Cache`, `X-Varnish`. Replace it wholesale with:

```python
NAI_SECURITY_STRIP_HEADERS = ["Server", "X-Powered-By"]  # [] disables stripping
```

Deleting a header that is not present is not an error, and matching is case-insensitive.

**It only reaches headers Django owns.** gunicorn and nginx set `Server` after Django returns —
strip those at that layer (`server_tokens off;`).

## Deploy checks

`nai-security` registers its checks under the `deploy` tag, so they run alongside Django's own
`security.W0xx` checks:

```bash
python manage.py check --deploy
```

| ID | Flags |
| --- | --- |
| `nai_security.W001` | A URL pattern resolves to a path `SecurityMiddleware` blocks — the view is unreachable |
| `nai_security.W002` | The admin is mounted at a default, guessable prefix (`admin/`, `django-admin/`) |
| `nai_security.W003` | Django is serving `static/` or `media/` through the URLconf with `DEBUG=False` |
| `nai_security.W004` | `ResponseHeaderMiddleware` is not in `MIDDLEWARE`, so responses may advertise the stack |
| `nai_security.W005` | `ALLOWED_HOSTS` contains `'*'` — any Host header is accepted |
| `nai_security.W006` | CORS allows every origin (worse when combined with credentials) |
| `nai_security.W007` | `NAI_SECURITY_TRUST_PROXY_HEADERS` is unset or not a proxy count (every client IP is `REMOTE_ADDR`), **or** it is set while `NAI_SECURITY_APPROVED_PROXIES` names no proxy network |
| `nai_security.W008` | Country rules are enabled but the GeoIP database is missing or unreadable |
| `nai_security.W009` | `robots.txt` has a `Disallow:` entry naming the admin or a path the perimeter blocks |
| `nai_security.W010` | Django 6.0+ sends no Content-Security-Policy: `ContentSecurityPolicyMiddleware` is missing, or `SECURE_CSP` and `SECURE_CSP_REPORT_ONLY` are both empty |
| `nai_security.W011` | JWTs are signed with RSA, ECDSA or EdDSA (`RS*`, `PS*`, `ES*`, `EdDSA`) in `SIMPLE_JWT['ALGORITHM']`, `NINJA_JWT['ALGORITHM']`, or allauth's `HEADLESS_JWT_ALGORITHM` when `HEADLESS_TOKEN_STRATEGY` is its JWT strategy |
| `nai_security.I011` | *(Info)* allauth's OIDC provider (`allauth.idp.oidc`) or django-oauth-toolkit (`OAUTH2_PROVIDER['OIDC_RSA_PRIVATE_KEY']`) signs ID tokens with RS256, which neither can change |
| `nai_security.W012` | `SECURE_CSP` `script-src` (else `default-src`) allows `'unsafe-inline'` without a nonce or hash, `'unsafe-eval'`, `*`, `http:`, `https:` or `data:` |
| `nai_security.W013` | `NAI_SECURITY_SECURITY_TXT` lacks `Contact` or `Expires`, or `Expires` is not a date, is past, or is more than a year ahead (RFC 9116) |
| `nai_security.W014` | Celery accepts `pickle` (`CELERY_ACCEPT_CONTENT`): a message from anyone who reaches the broker runs code |
| `nai_security.W015` | Django 6.1+ with `SIGNED_COOKIE_LEGACY_SALT_FALLBACK` still on |
| `nai_security.W016` | No MFA app (`allauth.mfa`, `django_otp`) is installed, or active staff accounts have no second factor |
| `nai_security.W017` | No `500.html` template and no `handler500`, so errors show Django's bare page |

`W005` and `W006` do inspect settings, but ones Django's own checks miss: `security.W020` fires only
when `ALLOWED_HOSTS` is **empty**, so `['*']` — the configuration that actually enables host-header
injection — passes it silently. Django ships no CORS checks at all.

`W001`–`W003` inspect the **URLconf**, which Django never looks at. Included URLconfs are followed, so `path('api/', include(...))` is reported with its full
prefix. An unloadable `ROOT_URLCONF` makes them return nothing rather than crash `manage.py check`.

`W010` is silent on Django 5.2, which has no built-in CSP, and when django-csp's
`csp.middleware.CSPMiddleware` is installed. A policy set by nginx or a CDN is invisible to it — silence it
with `SILENCED_SYSTEM_CHECKS = ["nai_security.W010"]`.

`W011` and `I011` follow NIST IR 8547 (final, October 2026): RSA, ECDSA and EdDSA signatures are deprecated
after 2030 and disallowed after 2035, because a large quantum computer forges them. HMAC (`HS256`, `HS512`)
is not affected. If only your own services verify the tokens, switch to `HS256` or `HS512`. If a third party
verifies them, there is nothing to switch to yet: PyJWT has no ML-DSA (RFC 9964). Silence `W011` until it
does. `I011` is an Info, so `check --deploy --fail-level WARNING` passes with it.

`W007` and `W008` read runtime state rather than settings alone. `W008` also reads
`SecuritySettings`, and stays silent if the database is unreachable — it reports a misconfigured
perimeter, not a broken one.

They are warnings, so `check --deploy` still exits 0. To gate a build on them:

```bash
python manage.py check --deploy --fail-level WARNING
```

## Injection signatures

Every request is matched against thirteen patterns across five surfaces — query string, form body,
cookies, `User-Agent`, `Referer`:

| Class | Rule ids |
| --- | --- |
| SQL injection | `SQLI_UNION` `SQLI_BOOLEAN` `SQLI_STACKED` `SQLI_TIME` `SQLI_ERROR` `SQLI_INLINE_COMMENT` |
| Other injection | `NOSQL_OPERATOR` `GRAPHQL_INTROSPECTION` `LDAP_INJECTION` `XPATH_INJECTION` `SSTI_TEMPLATE` `XXE_ENTITY` `HQL_INJECTION` |

Percent-encoding is decoded up to three times and inline `/* */` comments are stripped before
matching, so the usual obfuscations do not hide a payload.

**Log-only is the default and you should keep it that way until you have looked.** A match writes a
`SIGNATURE_MATCH` row to `SecurityLog` with the rule id in `details`. Set
`signature_blocking_enabled` once you have confirmed your own traffic does not match; the search box
of a site about databases will.

Non-form request bodies are **not** read — buffering a JSON or upload body on every request is a cost
the perimeter refuses to pay by default.

## Passive response scan

`nai_security.middleware.PassiveScanMiddleware` is opt-in. Added to `MIDDLEWARE`, it inspects
`text/html`, `text/plain` and `application/json` responses for:

| Rule id | Finds |
| --- | --- |
| `PRIVATE_KEY` | `-----BEGIN ... PRIVATE KEY-----` in a response body |
| `DBMS_ERROR` | Database error text (MySQL/Postgres/Oracle/SQLite/SQLSTATE) |
| `STACK_TRACE` | Python, Java or PHP tracebacks |
| `SECRET_IN_COMMENT` | `password` / `secret` / `api_key` / `token` inside an HTML comment |
| `INTERNAL_IP` | RFC1918, loopback or link-local addresses |
| `MISSING_HEADERS` | An HTML response without `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` or `Content-Security-Policy` |

Findings are recorded as one `PASSIVE_ALERT` row per response. It never blocks, never edits a
response, and skips streaming and file responses. A failure inside the scan is logged and swallowed —
a reporting layer must not be why a page 500s.

## Sealed security log

Makes `SecurityLog` tamper-evident. Rows are written exactly as before. The `security.seal_security_log`
task (or `manage.py seal_security_log`) then chains every row into a SHA-256 hash in id order, starting at
row 1, and signs each batch as a `SecurityLogSeal`. `manage.py verify_security_log` recomputes the chain. It
reports each seal whose rows were edited, deleted or inserted, whose signature or date does not match, or whose
predecessor is gone, including the first one.

| Setting | Signs with | Needs |
| --- | --- | --- |
| `NAI_SECURITY_LOG_MLDSA_SEED` | ML-DSA-65 (FIPS 204, post-quantum); anyone with the public key can verify | `pip install "nai-security[pq]"` (cryptography 48+ with OpenSSL 3.5+, which the PyPI wheels bundle) |
| `NAI_SECURITY_LOG_SIGNING_KEY` | HMAC-SHA256; only holders of the key can verify | nothing extra; at least 32 characters |

```bash
python -c "import secrets; print(secrets.token_hex(32))"        # NAI_SECURITY_LOG_MLDSA_SEED
python -c "import secrets; print(secrets.token_urlsafe(48))"    # NAI_SECURITY_LOG_SIGNING_KEY
python manage.py seal_security_log --public-key                # publish this for auditors
```

Set one of them in `.env`, never in code. With both set, new seals use ML-DSA and both verify, so you can
move from HMAC to ML-DSA without losing the old seals. `verify_security_log --public-key <hex>` uses that key
alone and rejects HMAC seals: a key that sits on the app host can forge those.

**Pin the head.** Each seal logs `SECURITY_LOG_SEALED rows <a>-<b> digest <d>` at INFO. Ship that line to a
log store the app host cannot rewrite, and verify with the latest digest from it:

```bash
python manage.py verify_security_log --expect-head <digest> --retention-days 90
```

Someone who deletes the newest seals and rewrites their rows is caught twice. The sealer remembers the head in
the Django cache and refuses to seal behind it (use Redis, not the database cache backend). `--expect-head`
catches it even when the cache was flushed.

**Retention.** `cleanup_security_logs` deletes rows only in whole seals made before the cutoff, and never deletes
a seal. `--retention-days` is the auditor's own window: a seal older than it may have no rows left, while a seal
inside it with missing rows is reported. It is a command-line value, not `log_retention_days`, because anyone who
can write the database can lower that one.

What it does not cover:

- **Whoever holds the key can re-seal everything.** Only the shipped digest lines catch that.
- **Rows newer than 60 seconds wait for the next run**, so a request still inside a transaction is not sealed
  half-written. Rows not sealed yet are not protected.
- **Size.** Seals are never deleted. An ML-DSA seal is about 4.6 KB, so every 15 minutes is about 160 MB a year.
  HMAC seals are a fraction of that.
- **Rotating a key** leaves older seals unverifiable with the new one. Run `verify_security_log` before rotating.

## Network blocks and feeds

`BlockedNetwork` holds CIDR blocks (`/8` and wider for IPv4, `/16` for IPv6 are refused). Sources: `manual`,
`auto` (IPv6 auto-blocks), `spamhaus` and `tor`. Turning a feed off stops its rows blocking at once and the next
sync deletes them. A feed is refused whole when it holds a private or over-broad range or fewer entries than
expected; entries covering a whitelisted IP or approved proxy are dropped. Each feed is fetched at most once an
hour. Spamhaus DROP data is © The Spamhaus Project, free for this use.

## Crawlers

`sync_ai_crawlers` imports the ai-robots-txt list (MIT) and sorts it by purpose: `block_ai_training` (default
on), `block_ai_search`, `block_ai_assistants` decide which of those rows are active. Names `sync_bad_bots` added
(GPTBot, ClaudeBot, ChatGPT-User, …) move under these toggles too. Rows you created are never changed.
`verify_crawlers` downloads the published IP ranges of Googlebot, Bingbot, Applebot, OpenAI and
Anthropic crawlers; a request claiming one of them from outside its ranges gets 403 (`FAKE_CRAWLER`), and a
verified crawler is never auto-blocked.

## Login attacks

- `credential_stuffing_ips`: failed logins for one username from this many client groups within
  `credential_stuffing_window_minutes` log `CREDENTIAL_STUFFING` and send one alert.
- `check_pwned_passwords`: add `nai_security.pwned.PwnedPasswordBackend` **first** in
  `AUTHENTICATION_BACKENDS`; after a successful login the password's SHA-1 prefix goes to Have I Been Pwned
  (k-anonymity, padded), a hit logs `PWNED_PASSWORD` and sets `request.session["nai_security_pwned_password"]`
  for your app to prompt a change. `nai_security.pwned.PwnedPasswordValidator` in `AUTH_PASSWORD_VALIDATORS`
  refuses a breached password at signup and change. The API being down never blocks a login.
- `flag_hosting_logins` marks logins from hosting networks suspicious; `hosting_blocked_paths` (one prefix a
  line) refuses hosting traffic on those paths. Both need the ASN database.

## Honeypots

`honeypot_paths` (one prefix a line, e.g. `/wp-admin/`) answers GET with a fake login page and POST with 403,
logs `HONEYPOT` and, with `honeypot_auto_block`, blocks the IP. With `honeypot_field_enabled`, a form POST that
fills the hidden field is refused; render it with `{% load nai_security %}{% nai_honeypot_field %}`. Do not list
paths real users or your own monitoring visit. A trap another site's page made the browser hit (`Sec-Fetch-Site: cross-site` or
`same-site`, e.g. an `<img src="/wp-admin/">`) is logged as `HONEYPOT_CROSS_SITE` and answered but never blocks, so it cannot get your
visitors blocked.

## Challenge and edge

`challenge_auto_blocks` shows auto-blocked visitors a Cloudflare Turnstile page instead of a 403; solving it
sets a signed cookie bound to the client's IP group. Manual and feed blocks are never challengeable. With a
`SECURE_CSP`, add `https://challenges.cloudflare.com` to `script-src` and `frame-src`, or the widget cannot load.
`push_blocks_to_edge` mirrors IP blocks and manual/auto network blocks to Cloudflare IP Access Rules (prefixes
Cloudflare accepts: `/16`, `/24`, `/32` IPv4; `/32`, `/48`, `/64`, `/128` IPv6), and removes the rule when the
block expires or is deleted.

## CSP reports and security.txt

```python
from nai_security.views import security_txt

urlpatterns = [
    path("security/", include("nai_security.urls")),  # POST /security/csp-report/
    path(".well-known/security.txt", security_txt),
]
```

Point `report-uri` (and a `report-to` endpoint) at `/security/csp-report/`. Reports over 64 KB or past the
hourly cap are refused; each violation is logged as `CSP_VIOLATION`. Any page can send reports in a visitor's
name, so `CSP_VIOLATION`, `CHALLENGE_PASSED`, `PWNED_PASSWORD` and `HONEYPOT_CROSS_SITE` never count toward an
auto-block.

## Admin dashboard

`/admin/nai_security/securitylog/dashboard/` shows the last 24 hours, 14 days of events, active blocks and the
last log seal. With Unfold, set `UNFOLD = {"DASHBOARD_CALLBACK": "nai_security.dashboard.dashboard_callback"}`
to get the same numbers under `nai_security` in the index context.

## Country modes

- **Blocklist mode:** use `BlockedCountry`
- **Allowlist mode:** use `AllowedCountry` (only listed countries pass)

Configure which mode is active in SecuritySettings.

Both modes **fail closed**: an IP whose country cannot be resolved — no GeoIP database, or a lookup
miss — is denied. Blocklist mode fails closed only while a `BlockedCountry` row exists, so an install
that blocks no country is unaffected; allowlist mode denies regardless, and an **empty** allowlist
denies every country rather than allowing all of them. Keep a `WhitelistedIP` row for
your own address, or a missing `.mmdb` locks you out of the admin too. `nai_security.W008` warns about
either. A fail-closed denial is logged as `COUNTRY_BLOCK` with an empty country code.

## Optional package settings

### django-axes

See [[Axes-Integration]].

### django-ratelimit

Use django-ratelimit decorators/middleware as usual — they are not replaced.

`RateLimitLoggingMiddleware` does two things: it **enforces** the active `RateLimitRule` rows (per
client IP, fixed window, longest matching path prefix wins, **429** past the limit) before the view
runs, and it **logs** when `request.limited` is true after it. A request it denies never reaches the
view, so django-ratelimit cannot count or 429 the same request a second time. Exempt paths, loopback
clients, `WhitelistedIP`, and `WhitelistedUser` with `rate_limit` or `all` are never limited.

## Localhost behavior

A loopback client (`127.0.0.1`, `::1`) bypasses blocking checks so local development keeps working —
but only when the request carries **no** forwarded headers and `REMOTE_ADDR` is a real IP. nginx
proxying to gunicorn on `127.0.0.1`, or over a unix socket where `REMOTE_ADDR` is empty, otherwise
made every request look local and turned the whole perimeter off.
