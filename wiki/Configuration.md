# Configuration

## Django settings

Every setting below is required. The package has no defaults. `NaiSecurityConfig.ready()` calls
`nai_security.conf.validate()`, so `manage.py`, `runserver`, WSGI and ASGI refuse to start without them:

```text
ImproperlyConfigured: nai-security settings: missing NAI_SECURITY_IPV6_PREFIX, GEOIP_PATH
```

The message names every missing key, never a value. The same check refuses a list setting that is not a list, a
JSON setting that is not an object, and a `NAI_SECURITY_RISK_POINTS` without an integer for each of its eight
point names.

Load them from the environment in `settings.py`:

```python
from nai_security.conf import from_environ

globals().update(from_environ())
```

`from_environ()` reads every key from `os.environ` (fill it from the host's `.env`, for example with docker compose
`env_file`). There is no fallback: it raises listing every key that is missing or cannot be parsed. You may set
the Django settings from your own config loader instead, as long as every key is set.
Never commit that `.env`.

| Format | In `.env` | Set in Python |
|--------|-----------|---------------|
| `int`, `float` | Digits | A number |
| `str` | The text as written; empty is allowed | A string |
| `csv` | Comma list; spaces and blank items are dropped, so empty is an empty list | A list or tuple (`NAI_SECURITY_APPROVED_PROXIES` and `NAI_SECURITY_CAPTCHA_HOSTNAMES` also take one string) |
| `int csv` | Comma list of integers | A list of integers |
| `JSON` | A JSON object, in single quotes so the `.env` reader keeps it as written | A dict |

| Setting | Format | What it controls |
|---------|--------|------------------|
| `NAI_SECURITY_TRUST_PROXY_HEADERS` | `int` | **Number** of reverse proxies in front of the app. `0` ignores `X-Forwarded-For`, so clients cannot spoof their IP. See *Reverse proxies* |
| `NAI_SECURITY_APPROVED_PROXIES` | `csv` | IPs/CIDRs allowed to set `X-Forwarded-For`. Add your proxy if it has a **public** address. Empty approves no proxy |
| `NAI_SECURITY_IPV6_PREFIX` | `int` | IPv6 prefix treated as one client by rate limits and auto-blocks; `128` = per address |
| `NAI_SECURITY_EXEMPT_PATHS` | `csv` | Paths that skip **every** middleware check. A trailing `*` exempts a subtree. Empty exempts nothing |
| `NAI_SECURITY_SETTINGS_CACHE_SECONDS` | `int` | How long the `SecuritySettings` row is cached; saving it clears it at once |
| `NAI_SECURITY_RULE_CACHE_SECONDS` | `int` | How long a blocked IP, the blocked and allowed countries, the blocked user agents and the rate-limit rules are cached; saving or deleting a row clears it at once |
| `NAI_SECURITY_BLOCK_MISS_CACHE_SECONDS` | `int` | How long "this IP is not blocked" is cached |
| `NAI_SECURITY_WHITELIST_CACHE_SECONDS` | `int` | How long a `WhitelistedIP` / `WhitelistedUser` lookup is cached; saving or deleting a row clears it at once |
| `NAI_SECURITY_GEOIP_CACHE_SECONDS` | `int` | How long a GeoIP country or ASN lookup (or its miss) is cached |
| `NAI_SECURITY_NETWORK_INDEX_MAX_AGE` | `int` | Seconds each process keeps its blocked-network and crawler-range index before rebuilding it, even with no change |
| `NAI_SECURITY_SIGNATURE_MAX_BYTES` | `int` | Size of the slices the injection signatures scan a request in, in characters. Slices overlap by half, so the whole request is read and a payload up to half a slice long is always found; a larger value means fewer, longer searches |
| `NAI_SECURITY_PASSIVE_MAX_BYTES` | `int` | Bytes of each response body `PassiveScanMiddleware` reads |
| `NAI_SECURITY_UA_REGEX_MAX_LENGTH` | `int` | Characters of the User-Agent a `regex` `BlockedUserAgent` pattern is matched against |
| `NAI_SECURITY_HONEYPOT_FIELD` | `str` | Hidden honeypot field name |
| `NAI_SECURITY_STRIP_HEADERS` | `csv` | Response headers `ResponseHeaderMiddleware` removes. Empty strips nothing |
| `NAI_SECURITY_BLOCK_COUNT_FLUSH_THRESHOLD` | `int` | Buffered blocks that flush a counter to the database at once |
| `NAI_SECURITY_BLOCK_COUNT_TTL` | `int` | Seconds a buffered `block_count` lives in the cache |
| `NAI_SECURITY_BLOCK_COUNT_FLUSH_SECONDS` | `int` | Fewest seconds between two flushes on traffic |
| `NAI_SECURITY_BLOCK_COUNT_LOCK_SECONDS` | `int` | How long one flush may hold its guard |
| `GEOIP_PATH` | `str` | GeoLite2/GeoIP2 Country `.mmdb` **file**, or a **directory** containing `GeoLite2-Country.mmdb`. Empty turns country lookups off |
| `NAI_SECURITY_GEOIP_ASN_PATH` | `str` | GeoLite2-ASN `.mmdb` for the hosting-network rules. Empty turns hosting checks off. Not derived from `GEOIP_PATH` |
| `NAI_SECURITY_HOSTING_ASNS` | `int csv` | ASNs counted as hosting networks: AWS, Google Cloud, Microsoft/Azure, DigitalOcean, OVH, Hetzner, Akamai-Linode, Vultr, Alibaba, Tencent, Oracle, Contabo, Scaleway, Leaseweb, M247, Datacamp, ColoCrossing |
| `NAI_SECURITY_MAXMIND_ACCOUNT_ID` | `str` | Free GeoLite account ID. With the licence key, `download_geoip` fetches from MaxMind and checks its published SHA-256; needed for `--edition ASN` |
| `NAI_SECURITY_MAXMIND_LICENSE_KEY` | `str`, secret | The MaxMind licence key for that account |
| `NAI_SECURITY_GEOIP_DOWNLOAD_TIMEOUT` | `float` | `download_geoip` timeout in seconds for each request to MaxMind or the mirror |
| `NAI_SECURITY_GEOIP_RELEASE` | `str` | Mirror release tag `download_geoip` fetches without MaxMind keys. Empty means `--release` is needed |
| `NAI_SECURITY_GEOIP_SHA256` | `str` | Expected SHA-256 of that release's `.mmdb`. Used only for the release in `NAI_SECURITY_GEOIP_RELEASE`; change both together |
| `NAI_SECURITY_FEED_TIMEOUT` | `float` | Timeout in seconds for each public list download: Spamhaus, Tor, disposable domains, ai-robots-txt, crawler ranges |
| `NAI_SECURITY_FEED_REFETCH_SECONDS` | `int` | Fewest seconds between two Spamhaus or Tor downloads |
| `NAI_SECURITY_CLOUDFLARE_API_TOKEN` | `str`, secret | Token with *Firewall Services: Edit*, for `push_blocks_to_edge` |
| `NAI_SECURITY_CLOUDFLARE_ZONE_ID` | `str` | Zone the edge rules go to; set this or the account ID |
| `NAI_SECURITY_CLOUDFLARE_ACCOUNT_ID` | `str` | Account the edge rules go to, instead of one zone |
| `NAI_SECURITY_CLOUDFLARE_TIMEOUT` | `float` | Cloudflare API timeout in seconds |
| `NAI_SECURITY_EDGE_BATCH` | `int` | Rules created, and rules removed, per block type per run |
| `NAI_SECURITY_TURNSTILE_SITE_KEY` | `str` | Cloudflare Turnstile site key for `challenge_auto_blocks` |
| `NAI_SECURITY_TURNSTILE_SECRET_KEY` | `str`, secret | Turnstile secret; it also verifies signup CAPTCHAs |
| `NAI_SECURITY_CHALLENGE_PASS_MINUTES` | `int` | How long a solved challenge lets the IP through |
| `NAI_SECURITY_CAPTCHA_PROVIDER` | `str` | `turnstile`, `altcha` (self-hosted, `nai-security[altcha]`), or the dotted path of a class with `verify(token, ip)` |
| `NAI_SECURITY_CAPTCHA_TIMEOUT` | `float` | Siteverify timeout in seconds |
| `NAI_SECURITY_CAPTCHA_RETRIES` | `int` | Retries on network errors and 5xx |
| `NAI_SECURITY_CAPTCHA_HOSTNAMES` | `csv` | Hostnames a token must be solved on (exact match). Empty accepts any site |
| `NAI_SECURITY_MX_TIMEOUT` | `float` | MX lookup timeout in seconds for `mx_check_enabled` |
| `NAI_SECURITY_MX_CACHE_SECONDS` | `int` | How long an MX lookup is cached |
| `NAI_SECURITY_PWNED_TIMEOUT` | `float` | Pwned Passwords API timeout in seconds; on a timeout the password is not checked |
| `NAI_SECURITY_RISK_SIGNALS` | `csv` | Dotted paths of the signal functions, each `(context) -> (points, reason) \| None` |
| `NAI_SECURITY_RISK_POINTS` | `JSON` | Points per risk signal. This is the whole table: it is not merged over built-in points, and each of the eight names needs an integer |
| `NAI_SECURITY_RISK_CAPTCHA_WINDOW_MINUTES` | `int` | CAPTCHA failures from the signup IP count within this many minutes of signup |
| `NAI_SECURITY_RISK_REALERT_HOURS` | `int` | Hours before the same account is acted on again |
| `NAI_SECURITY_SWEEP_BATCH` | `int` | Accounts per risk sweep |
| `NAI_SECURITY_EXPIRY_BATCH` | `int` | Accounts per unverified-expiry run |
| `NAI_SECURITY_EMAIL_VERIFIED_CHECK` | `str` | Dotted path to `(user) -> bool` for accounts counted as verified. Empty uses django-allauth |
| `NAI_SECURITY_PROTECTED_ACCOUNT_CHECK` | `str` | Dotted path to `(user) -> bool` for accounts never auto-locked. Empty protects only staff, superusers and whitelisted users |
| `NAI_SECURITY_ALERTS_PER_HOUR` | `int` | Alert cap |
| `NAI_SECURITY_TELEGRAM_BOT_TOKEN` | `str`, secret | Telegram bot for alerts, with `telegram_notifications` on |
| `NAI_SECURITY_TELEGRAM_CHAT_ID` | `str` | Telegram chat the alerts go to |
| `NAI_SECURITY_TELEGRAM_TIMEOUT` | `float` | Telegram send timeout in seconds |
| `NAI_SECURITY_LOG_CLEANUP_BATCH` | `int` | `SecurityLog` rows deleted per batch by `security.cleanup_security_logs` |
| `NAI_SECURITY_LOG_SEAL_CHUNK_SIZE` | `int` | `SecurityLog` rows read per database round trip while sealing or verifying the log |
| `NAI_SECURITY_LOG_SIGNING_KEY` | `str`, secret | HMAC-SHA256 key for log seals: empty, or at least 32 characters. See *Sealed security log* |
| `NAI_SECURITY_LOG_MLDSA_SEED` | `str`, secret | ML-DSA-65 seed for log seals, in hex. Empty turns ML-DSA seals off |
| `NAI_SECURITY_CSP_REPORT_MAX_BYTES` | `int` | Largest CSP report body accepted; larger is refused with 413 |
| `NAI_SECURITY_CSP_REPORTS_PER_POST` | `int` | Violations logged from one POST |
| `NAI_SECURITY_CSP_REPORTS_PER_HOUR` | `int` | CSP reports accepted per client an hour |
| `NAI_SECURITY_SECURITY_TXT` | `JSON` | RFC 9116 fields for the `security.txt` view, e.g. `{"Contact":"mailto:security@example.com","Expires":"2027-06-30T00:00:00Z"}`. `{}` answers 404 |

### Reverse proxies

`NAI_SECURITY_TRUST_PROXY_HEADERS` is a **count**, not a switch:

| Deployment | Value |
| --- | --- |
| No proxy — gunicorn or runserver exposed directly | `0` |
| One nginx / one load balancer | `1` |
| nginx behind Cloudflare | `2` |

The client sits that many hops from the **right** of `X-Forwarded-For`: each proxy appends the peer
it heard from, so the leftmost entry is whatever the client prepended. A chain shorter than the count
falls back to `REMOTE_ADDR`.

**The count alone is not a trust decision.** A forwarded chain is only honoured when `REMOTE_ADDR` —
the one address a client cannot set — is an approved proxy, listed in `NAI_SECURITY_APPROVED_PROXIES`.
For nginx or gunicorn on the same host or network, list loopback and the private ranges it uses. A proxy
that reaches the app from a **public** address — a cloud load balancer, a CDN such as Cloudflare — must be
added:

```bash
NAI_SECURITY_APPROVED_PROXIES=127.0.0.0/8,::1/128,173.245.48.0/20,103.21.244.0/22
```

The value is the whole list; nothing else is added to it, so keep loopback if you also proxy locally. An
empty value approves no proxy: no forwarded chain is honoured, and `nai_security.W007` warns while the
proxy count is above `0`. An entry that is not an IP or CIDR is logged and approves nothing. If the app can be reached directly from the
internet, no part of a forwarded chain is evidence of anything — that is the case this exists for.

`X-Real-IP` is **not** read — the client sets it as easily as a proxy does.

From `.env` the value must be an integer, or `from_environ()` refuses to start. Set in Python, `True` is
read as `1` and a digit string (`"3"`) is read. Anything else — a negative number, `"yes"`, a list —
resolves to `0` and trusts nothing, rather than raising a 500 on every request. `nai_security.W007`
reports it at deploy time.

Count too low and you read a proxy's address for every client; too high and no chain ever matches, so
every client is `REMOTE_ADDR`. Either way IP blocks and whitelists apply to the wrong address.

### Exempt paths

An exempt path skips **every** check — IP, country, user-agent and path blocking — and is matched
before `SecuritySettings` is loaded. That is deliberate: it is what lets `/health/` still answer when
the database is down. It also means an exempt path is entirely unprotected, so keep the list short.

List your health checks here. The value is the whole list, and an empty value exempts nothing. With a subtree:

```bash
NAI_SECURITY_EXEMPT_PATHS=/health/,/health,/metrics/,/exports/*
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
- Signup velocity, CAPTCHA and email-domain checks — see [[Signup-Protection]]
- Automated account response and unverified-account expiry — see [[Automated-Account-Response]]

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

`NAI_SECURITY_STRIP_HEADERS` is the whole list: name every response header that tells a visitor what you run. An
empty value strips nothing:

```bash
NAI_SECURITY_STRIP_HEADERS=Server,X-Powered-By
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
| `nai_security.W007` | `NAI_SECURITY_TRUST_PROXY_HEADERS` is `0` or not a proxy count (every client IP is `REMOTE_ADDR`), **or** it is above `0` while `NAI_SECURITY_APPROVED_PROXIES` approves no network (an empty list, or no entry parses) |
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
| `nai_security.W018` | `captcha_enabled` with the Turnstile provider but no `NAI_SECURITY_TURNSTILE_SECRET_KEY` |
| `nai_security.W019` | `notify_on_auto_block`, `auto_response_enabled` or `unverified_expiry_enabled` is on but no notification channel is set, so every alert is dropped |
| `nai_security.W020` | `mx_check_enabled` without dnspython (`nai-security[dns]`) |
| `nai_security.W021` | `NAI_SECURITY_PROTECTED_ACCOUNT_CHECK`, `NAI_SECURITY_EMAIL_VERIFIED_CHECK` or `NAI_SECURITY_CAPTCHA_PROVIDER` cannot be imported |
| `nai_security.W022` | `unverified_expiry_enabled` without django-allauth or `NAI_SECURITY_EMAIL_VERIFIED_CHECK`, so nothing expires |
| `nai_security.W023` | `DATA_UPLOAD_MAX_MEMORY_SIZE`, `DATA_UPLOAD_MAX_NUMBER_FIELDS` or `DATA_UPLOAD_MAX_NUMBER_FILES` is `None`, which turns that request limit off |
| `nai_security.W024` | `PASSWORD_HASHERS` starts with a weak hasher (MD5, SHA1, crypt), so new passwords are stored with it |
| `nai_security.W025` | `SESSION_COOKIE_SAMESITE` or `CSRF_COOKIE_SAMESITE` is `'None'` or `False`, so the cookie travels on cross-site requests |
| `nai_security.W026` | `USE_X_FORWARDED_HOST` is on without `NAI_SECURITY_TRUST_PROXY_HEADERS` and `NAI_SECURITY_APPROVED_PROXIES`, so the client controls the Host |
| `nai_security.W027` | `captcha_enabled` with `NAI_SECURITY_CAPTCHA_PROVIDER = 'altcha'` but the `altcha` package is not installed |
| `nai_security.W028` | `private_paths` is set without PyJWT or cryptography (`nai-security[access]`), so every private page answers 503 |
| `nai_security.W029` | The project's own code builds SQL from text — an f-string, `%`, `+` or `.format()` passed to `raw()`, `execute()`, `executemany()` or `RawSQL`, or SQL given to `QuerySet.extra()`. Lists each file and line; tests, migrations and installed packages are skipped, and a line ending in `# nosec` is left out after review |
| `nai_security.W030` | `AUTH_PASSWORD_VALIDATORS` is empty (Django's default), so any password is accepted, one character long included |
| `nai_security.W031` | `CSRF_TRUSTED_ORIGINS` trusts a plain `http://` origin other than localhost, or a wildcard as wide as a top-level domain (`https://*.com`) |
| `nai_security.W032` | `SECURE_PROXY_SSL_HEADER` is set without `NAI_SECURITY_TRUST_PROXY_HEADERS` and `NAI_SECURITY_APPROVED_PROXIES`, so a direct request can claim https |
| `nai_security.W033` | A scraper rule is on but `scraper_exempt_paths` is empty: API clients, webhooks and the mobile app are judged as page visitors |
| `nai_security.W034` | `block_hosting_pages` is on but `NAI_SECURITY_GEOIP_ASN_PATH` is empty, so the rule holds nothing |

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

Every request is matched against SQL (union, boolean, stacked, time, error, inline comment), NoSQL, GraphQL
introspection, LDAP, XPath, template (SSTI), XXE, HQL, path traversal, Log4Shell, Shellshock, command
injection, cloud-metadata SSRF, attack-tool callback domains (`oast.*`, `oastify.com`, `interact.sh`...), XSS
and null-byte patterns, across every part a view can read: the path, the
query string, every header, cookie names and values, form field names and values (each value of a repeated
field), upload file names, and the body. A JSON body is matched key by key and value by value after
decoding, so `\u0027` is a quote again; an XML body is matched with its entities (`&apos;`) decoded too; any
other text body is matched as it is, and parsed as JSON when it is JSON whatever its `Content-Type`. Binary
bodies (`image/`, `audio/`, `video/`, `font/`, `application/octet-stream`, PDF, ZIP, gzip) are not read.

Percent-encoding is decoded up to three times and inline `/* */` comments are stripped before
matching, so the usual obfuscations do not hide a payload.

**Log-only is the default and you should keep it that way until you have looked.** A match writes a
`SIGNATURE_MATCH` row to `SecurityLog` with the rule id in `details`. Set
`signature_blocking_enabled` once you have confirmed your own traffic does not match; the search box
of a site about databases will.

A body is read through `request.body`, which Django keeps, so the view reads the same bytes. A body over
`DATA_UPLOAD_MAX_MEMORY_SIZE` is not read: Django refuses it with a 400 as soon as the view reads it. With
that limit set to `None` (`W023`) any body is read, as the view would read it. Each value is matched on its
own, so two harmless values never add up to a match, and the scan runs in slices of
`NAI_SECURITY_SIGNATURE_MAX_BYTES` that overlap by half, so padding never pushes a payload out of reach.
An ordinary 2 MB JSON body takes a few hundredths of a second; one packed with the characters the rules
look for, a few tenths.

`signature_exempt_paths` (one prefix a line) is never scanned: an endpoint that takes attack text on
purpose, such as the inputs of a security-testing product or a code editor's save, would otherwise match
on every request.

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
| `NAI_SECURITY_LOG_MLDSA_SEED` | ML-DSA-65 (FIPS 204, post-quantum); anyone with the public key can verify | `pip install "nai-security[pq]"` (cryptography 50+ with OpenSSL 3.5+, which the PyPI wheels bundle) |
| `NAI_SECURITY_LOG_SIGNING_KEY` | HMAC-SHA256; only holders of the key can verify | nothing extra; at least 32 characters |

```bash
python -c "import secrets; print(secrets.token_hex(32))"        # NAI_SECURITY_LOG_MLDSA_SEED
python -c "import secrets; print(secrets.token_urlsafe(48))"    # NAI_SECURITY_LOG_SIGNING_KEY
python manage.py seal_security_log --public-key                # publish this for auditors
```

Set one of them in `.env` and leave the other empty; never put either in code. With both set, new seals use ML-DSA and both verify, so you can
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
expected; entries covering a whitelisted IP or approved proxy are dropped. Each feed is fetched at most once per
`NAI_SECURITY_FEED_REFETCH_SECONDS`. Spamhaus DROP data is © The Spamhaus Project, free for this use.

## Crawlers

`sync_ai_crawlers` imports the ai-robots-txt list (MIT) and sorts it by purpose: `block_ai_training` (default
on), `block_ai_search`, `block_ai_assistants` decide which of those rows are active. The AI names `sync_bad_bots`
adds (GPTBot, ClaudeBot, CCBot, Bytespider: training; ChatGPT-User: assistant) follow the same toggles, with or
without `sync_ai_crawlers`. Rows you created are never changed.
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
  line) refuses hosting traffic on those paths; `/` covers the whole site. Both need the ASN database at
  `NAI_SECURITY_GEOIP_ASN_PATH`.

## Scrapers

Rules for pages, all off until turned on. List `scraper_exempt_paths` first: one prefix a line for what
servers and apps call (`/api/`, `/_allauth/`, webhooks, health checks). Those paths are never judged by the
rules below, because API clients and mobile apps use the same libraries scrapers do (`W033`).

- `block_scraper_tools`: 403 `SCRAPER_BLOCK` for HTTP libraries and command-line tools (python-requests,
  aiohttp, httpx, curl, wget, Go, Java, okhttp, Node, axios, Guzzle, Ruby, Postman...), headless browsers
  (HeadlessChrome, PhantomJS), site copiers (HTTrack, SiteSucker...) and requests with no user agent. Not a
  hostile action: it never blocks the IP.
- `block_hosting_pages`: page requests from cloud-hosting networks (`NAI_SECURITY_HOSTING_ASNS`) are held,
  logged as `HOSTING_BLOCK`. A search engine inside its published ranges passes, so the admin refuses this
  without `verify_crawlers`; link previews (Slack, Discord, Telegram, WhatsApp, Facebook, X, LinkedIn...) and
  uptime monitors pass by user agent; a signed-in user is never held. Needs GeoLite2-ASN (`W034`).
- `page_views_per_minute` (0 = off): an address (an IPv6 `/64`) loading more pages than this in one minute is
  held for the rest of that minute, logged once as `PAGE_FLOOD`. Verified search engines are not counted.

Held means a Turnstile challenge when `NAI_SECURITY_TURNSTILE_SITE_KEY` and `_SECRET_KEY` are set: a person
on a VPN solves it once and browses for `NAI_SECURITY_CHALLENGE_PASS_MINUTES`; a scraper does not. Without
the keys, a 403 for cloud traffic and a 429 with `Retry-After` for a flood.

These rules see only what Django serves. Pages a separate frontend renders (Next.js, a CDN) need the same
rules at the edge: Cloudflare's *Block AI bots* and a WAF rule on hosting networks. Do not turn on Cloudflare
Bot Fight Mode for a site with an API or mobile app: it cannot be skipped per path and challenges their
traffic too.

## AI attack agents

- `agentic_detection_enabled` (on): a request carrying an agentic attack framework's mark gets 403 and logs
  `AGENTIC_ATTACK` with the rule: `AGENT_UA` (ARTEX, HexStrike, CyberStrikeAI, ScopeWeaver, AntiFox, Decepticon and three
  tool user agents seen with them), `AGENT_MARKER` (a fixed probe string in the path or query), `AGENT_HEADER`
  (`X-ARTX-KEY`, `X-ARTEX-Replay-Nonce`) or `JWT_ALG_NONE` (an unsigned token in the URL, `Authorization` or a
  cookie). A site that accepts unsigned tokens by design lists that path in `NAI_SECURITY_EXEMPT_PATHS`.
- `agentic_auto_block` (on): also blocks the IP at once, and blocks an IP whose AI coding assistant page reader
  (`Claude-User (claude-code/`, `QwenCode/`, `KimiCLI/`, `opencode/`, `agent-zero/`) was followed within the hour by
  a blocked user agent, a dangerous path, a blocking signature match or a fingerprint (`AGENTIC_ATTACK`
  "reader then ..."). A URL mark another site's page made the browser send is logged as `AGENTIC_CROSS_SITE`,
  refused, and never blocks.
- `rotating_probe_ips` (0 = off) and `rotating_probe_window_minutes` (40): one `ROTATING_PROBE` log and alert when
  that many different IPs probe within a window, averaging at most 10 probes each, with probes at least half of
  the traffic to login, admin, account, checkout and upload paths. A probe is a request refused as hostile, or one
  of those paths answered 400 or above.

For sites that serve no MCP server or model API, the README lists decoy paths for `honeypot_paths`.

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
block expires or is deleted. With `challenge_auto_blocks` and the Turnstile keys set, an auto-block is sent to Cloudflare
as a Managed Challenge instead of a block, so a person can still get through; rules sent before 4.1.0 keep their mode
until the block ends.

## Cloudflare: private pages and origin

Everything here is in `SecuritySettings`, starts empty, and is yours to fill in. Install `nai-security[access]`.

**1. Put the pages behind Cloudflare Access.** In Cloudflare: *Zero Trust → Access controls → Applications → Create new
application → Self-hosted and private → Add public hostname*. Add each private path (admin, API docs, the OpenAPI
schema) and an *Allow* policy with your team's emails. In Cloudflare `example.com/docs/*` does not cover
`example.com/docs`, so add both. Leave health checks and the public API out, or clients are sent to a login page.

**2. List the same paths here.**

| Field | Value |
| --- | --- |
| `private_paths` | One path per line. A line covers everything below it; `*` matches anything, slashes too. Write the path as Django sees it |
| `access_team_domain` | Your team domain, ending in `.cloudflareaccess.com` |
| `access_audiences` | The application's *Application Audience (AUD) Tag*, from *Additional settings*; one per line |

Cloudflare signs a token into every request Access lets through. The server checks its signature, team, application and
expiry, so a request sent straight to the server, past Cloudflare, gets 403. It is logged as `PRIVATE_PATH` and counts
toward an auto-block; one another site's page triggered is logged as `PRIVATE_PATH_CROSS_SITE` and never does. No one is
exempt: not an allowlisted IP, not a signed-in user. When the token cannot be checked (Cloudflare's keys unreachable,
the cache down, or the extra missing: `nai_security.W028`), the page answers 503 and nobody is blamed. A path in
`NAI_SECURITY_EXEMPT_PATHS` skips this check too.

**3. Refuse requests that skip Cloudflare.** `manage.py cloudflare_secret` prints a header and a secret derived from your
`SECRET_KEY`. In Cloudflare: *Rules → Create rule → Request Header Transform Rule*, all incoming requests, *Set static*.
Then turn on `cloudflare_only`. A request without the header gets 403 and is logged as `ORIGIN_BYPASS`, which never
blocks an IP, so a deleted rule cannot get your visitors blocked. Allowing only Cloudflare's IP ranges is not enough: every
Cloudflare customer shares them. Before changing `SECRET_KEY`, put the old one in `SECRET_KEY_FALLBACKS`, then update
the rule.

**You cannot lock yourself out from the admin.** A save that would close this page to the request making it is refused.
Requests from the server itself always pass. If a rule or application is deleted in Cloudflare later, clear the fields
from a shell on the server: `SecuritySettings.load()`, set the fields, `save()`.

**4. Check from outside:**

```bash
python manage.py check_endpoints https://example.com --private /docs/ --private /openapi.json --public /health/
```

## CSP reports and security.txt

```python
from nai_security.views import security_txt

urlpatterns = [
    path("security/", include("nai_security.urls")),  # POST /security/csp-report/
    path(".well-known/security.txt", security_txt),
]
```

Point `report-uri` (and a `report-to` endpoint) at `/security/csp-report/`. Reports over `NAI_SECURITY_CSP_REPORT_MAX_BYTES` or past the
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

`RateLimitLoggingMiddleware` does two things (a rule for `/` covers every path): it **enforces** the active `RateLimitRule` rows (per
client IP, signed-in user or header value, fixed or sliding window, longest matching path prefix wins,
**429** past the limit) before the view runs, and it **logs** when `request.limited` is true after it. A request it denies never reaches the
view, so django-ratelimit cannot count or 429 the same request a second time. Exempt paths, loopback
clients, `WhitelistedIP`, and `WhitelistedUser` with `rate_limit` or `all` are never limited.

## Localhost behavior

A loopback client (`127.0.0.1`, `::1`) bypasses blocking checks so local development keeps working —
but only when the request carries **no** forwarded headers and `REMOTE_ADDR` is a real IP. nginx
proxying to gunicorn on `127.0.0.1`, or over a unix socket where `REMOTE_ADDR` is empty, otherwise
made every request look local and turned the whole perimeter off.
