# Upgrading

```bash
pip install -U nai-security
python manage.py migrate
```

## `2.0.0`

**Breaking.** One migration (`0008`), one new `SecuritySettings` field.

### `NAI_SECURITY_TRUST_PROXY_HEADERS` is a proxy count, not a boolean

```python
NAI_SECURITY_TRUST_PROXY_HEADERS = 2  # nginx behind Cloudflare
```

| Deployment | Value |
| --- | --- |
| No proxy | `0` (default) |
| One nginx / load balancer | `1` |
| nginx behind Cloudflare | `2` |

The client sits that many hops from the **right** of `X-Forwarded-For` — each proxy appends the peer
it heard from, so the leftmost entry is whatever the client prepended. `True` still means `1` and a
digit string (`"3"`) is read, but a negative, non-numeric, or wrong-typed value now resolves to
**0, trusting nothing**, instead of silently meaning 1. An install behind two or more proxies that
leaves this at `True` reads the inner proxy’s address as the client on every request. New check
`nai_security.W007` reports it.

### Forwarded headers are only honoured from an approved proxy

New setting `NAI_SECURITY_APPROVED_PROXIES`. The hop count above is applied only when `REMOTE_ADDR`
is one of these networks; from any other peer the chain is client-written end to end and
`REMOTE_ADDR` is used instead. Unset, it approves loopback and the private ranges, so **nginx or
gunicorn on the same host or network needs no change**.

**Change required if your proxy reaches the app from a public address** — a cloud load balancer, or
the `nginx behind Cloudflare` example above. List its ranges, or every client behind it now resolves
to the proxy itself:

```python
NAI_SECURITY_APPROVED_PROXIES = ["173.245.48.0/20", "103.21.244.0/22"]  # replaces the defaults
```

`nai_security.W007` reports a proxy count set without a list.

**`X-Real-IP` is no longer read at all.** A chain shorter than the count falls back to `REMOTE_ADDR`.
The client sets `X-Real-IP` as easily as a proxy does, and it was previously trusted verbatim
whenever the forwarded chain came up short.

**The loopback bypass now requires a loopback peer *and* no forwarded headers.** nginx proxying to
gunicorn on `127.0.0.1` — or over a unix socket, where `REMOTE_ADDR` is empty — otherwise made every
request look local and skipped the entire perimeter.

### Both country modes fail closed

An IP whose country cannot be resolved is now **denied**, not allowed — making the GeoIP database
unreadable used to wave everyone through. Allowlist mode denies whenever it is on. Blocklist mode
denies only while a `BlockedCountry` row exists, so an install that blocks no country is unaffected;
the denial is logged as `COUNTRY_BLOCK` with an empty `country_code`, which is how you tell it from
a real country match. Add a `WhitelistedIP` row for your own address before upgrading, or a missing
`.mmdb` locks you out of the admin too. New check `nai_security.W008` warns when country rules are on
and the database is not readable.

### `email_blocking_enabled` / `domain_blocking_enabled` are wired up

Both toggles were admin-visible and read nowhere. `BlockedEmail.is_email_blocked()` and
`BlockedDomain.is_domain_blocked()` now return `False` while the matching toggle is off. If you
unticked either one and still expected the block to apply, retick it.

### Security log retention (migration `0008`)

`SecuritySettings.log_retention_days` (default **90**, `0` = keep everything) and a new
`security.cleanup_security_logs` task that deletes older `SecurityLog` rows in bounded batches:

```python
"security-cleanup-logs": {
    "task": "security.cleanup_security_logs",
    "schedule": crontab(minute=30, hour=3),
},
```

Nothing is deleted until you schedule it. On a table that has never been pruned the first run can
remove a lot of rows — set the retention you are willing to defend first.

### `NAI_SECURITY_EXEMPT_PATHS = ['*']` raises at startup

A bare `'*'` exempted every request and silently disabled `SecurityMiddleware`; it now raises
`ImproperlyConfigured`. Remove the middleware instead. Trailing-`*` prefixes are unchanged in intent
but now anchor on `/` segments and normalize both sides, so `/export*` no longer covers
`/exports-internal/` and `/exports/*` is not reachable as `/exports/../.env`.

Worth knowing either way: an exempt path skips **every** check, not only path blocking, and is
matched before `SecuritySettings` is loaded — that is what lets `/health/` answer with the database
down, and it means an exempt path is unprotected.

### `download_geoip` refuses unverified downloads and exits non-zero

A `--release` (or `NAI_SECURITY_GEOIP_RELEASE`) other than the pinned default, with no `--sha256`
(or `NAI_SECURITY_GEOIP_SHA256`), now raises `CommandError` and installs nothing. Pass
`--allow-unverified` to accept the mirror’s bytes anyway. Every failure exits non-zero where 1.18.0
printed a warning and exited 0, so **cron jobs will start reporting failures they used to swallow**.

### Dependencies

- `redis` is no longer installed by default — it is only needed for Django's Redis cache backend.
  Install `nai-security[redis]` (also part of `[all]`).
- Floors raised to the security-fixed releases: Django 5.2.18, requests 2.33.0, celery 5.6.0,
  redis 7.4.0. `django-unfold` is capped below 1.0.
- The `[ratelimit]` extra is gone — nothing in the package imports django-ratelimit. If you use its
  decorators, depend on `django-ratelimit` directly.

### Also

- `check --deploy` now registers ten checks — `W007`–`W010` are new. `W010` (Django 6.0+ only) warns
  when no Content-Security-Policy is sent; silence it if your proxy sets one.
- `SecurityLog` rows can no longer be deleted from the admin. The audit trail was erasable, and
  deleting rows also reset the auto-blocker’s event counts.
- A `BlockedUserAgent` regex containing a nested quantifier (`(a+)+`) is rejected on save, and regex
  matching is capped at the first 512 characters of the User-Agent.
- `WhitelistedUser`’s user picker is a raw id rather than an autocomplete, which raised `admin.E040`
  — and so broke the whole admin — in projects whose user `ModelAdmin` has no `search_fields`.

## 1.18.0

Two new deploy checks. No migration, no API change, nothing changes at request time.

| ID | Flags |
| --- | --- |
| `nai_security.W005` | `ALLOWED_HOSTS` contains `'*'` |
| `nai_security.W006` | CORS allows every origin — escalated when `CORS_ALLOW_CREDENTIALS` is also on |

`W005` exists because Django's `security.W020` only fires on an **empty** `ALLOWED_HOSTS`. A wildcard
passes it, yet the wildcard is what lets an attacker control the Host header — which reaches
password-reset links, `build_absolute_uri()` output, and cache keys.

`W006` exists because Django ships no CORS checks; `django-cors-headers` is third-party. Both the
modern `CORS_ALLOW_ALL_ORIGINS` and the legacy `CORS_ORIGIN_ALLOW_ALL` are read.

Derived from the 0xInfection/TIDoS check classes: host header injection (87), insecure CORS (77).

**Deliberately not added:** cross-site tracing (89) and HTTP method enumeration (37). Django already
returns 405 for TRACE and handles OPTIONS correctly, so a check for either would report a risk this
stack does not have.

## 1.17.0

**Path blocking now also matches file extensions.** Requests ending in an editor/backup leftover
(`.bak` `.old` `.orig` `.save` `.swp` `.swo` `.tmp`), data or key material (`.sql` `.log` `.pem`
`.key` `.sqlite` `.sqlite3` `.db`), or a script Django never executes (`.php` `.php5` `.phtml`
`.asp` `.aspx` `.jsp` `.cgi`) return 403 and log `PATH_BLOCK`.

Archives are blocked **only at the site root**, so `/backup.zip` is refused while
`/media/user/report.zip` is not.

**This is a behaviour change on upgrade.** If a real route ends in one of those extensions, add it to
`NAI_SECURITY_EXEMPT_PATHS` — exempt paths are checked before every blocking rule. Set
`path_blocking_enabled = False` in admin to turn the whole feature off.

Derived from the 0xInfection/TIDoS check classes: backdoor locations (47), backup locations (48),
password-file locations (49), logfile locations (53).

## 1.16.0

New **`ResponseHeaderMiddleware`** — removes headers that fingerprint the stack.

- Add it to `MIDDLEWARE` **first**, so it sees the response after every other middleware has
  finished with it. It is opt-in; installing 1.16.0 changes nothing until you add it.
- Strips by default: `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`,
  `X-Runtime`, `X-Generator`, `X-Drupal-Cache`, `X-Varnish`.
- Override with `NAI_SECURITY_STRIP_HEADERS` (a list; it **replaces** the default, and `[]` disables).
- New check `nai_security.W004` warns under `check --deploy` when the middleware is absent.

**Limit worth knowing:** this only reaches headers Django owns. A `Server` header added by gunicorn
or nginx is set *after* Django returns, and must be removed at that layer
(`server_tokens off;` in nginx).

## 1.15.0

New **deploy checks**. No migration, no API change, nothing changes at request time.

Three checks register under Django's `deploy` tag and appear in `manage.py check --deploy`:

| ID | Flags |
| --- | --- |
| `nai_security.W001` | A URL pattern resolves to a path `SecurityMiddleware` blocks — the view is unreachable |
| `nai_security.W002` | The admin is mounted at a default, guessable prefix |
| `nai_security.W003` | Django serves `static/`/`media/` through the URLconf with `DEBUG=False` |

Django's own checks inspect **settings** only; these inspect the **URLconf**. They are warnings, so
`check --deploy` still exits 0 — use `--fail-level WARNING` to gate a build on them.

## 1.14.1

Fixes two startup crashes on installs without the full extra set. No API change, no migration.

- **`TypeError: duplicate base class ModelAdmin`** — with `django-import-export` absent, the admin
  fell back to `ImportExportModelAdmin = ModelAdmin`, so two admin classes were declared with the
  same base twice. Plain `pip install nai-security` plus `django.contrib.admin` could not start.
- **`RuntimeError: Model class axes.models.AccessFailureLog doesn't declare an explicit app_label`**
  — with `django-axes` installed as a package but **not** in `INSTALLED_APPS`, importing it raises
  `RuntimeError`, which the `except ImportError` guards did not catch. Four call sites now gate on
  `django.apps.apps.is_installed('axes')` instead.

Installing an extra without adding its app to `INSTALLED_APPS` is now safe — the feature is inactive
rather than fatal.

## 1.14.0

New **Path Blocking** check in `SecurityMiddleware` (two migrations):

- Run `python manage.py migrate` — `0006` adds `SecuritySettings.path_blocking_enabled` (**default on**);
  `0007` adds `PATH_BLOCK` to the `SecurityLog.action` choices.
- Requests to any dotfile path (`/.git`, `/.env`, `/.ssh`, `/.aws`, …) and to `/server-status`,
  `/server-info`, `/phpinfo`, `/wp-config.php`, `/web.config`, `/id_rsa` now return **403** and log a
  `PATH_BLOCK` security event.
- `/.well-known/` stays reachable, so ACME / Let's Encrypt renewal is unaffected — but it is not a
  shelter: a dotfile nested under it (`/.well-known/.git/config`) is still blocked.
- Paths are normalized before matching, so `//.git/config` and `/./.git/config` are blocked too.
- Turn it off in admin → Security Settings → **Path blocking enabled**.

## 1.13.0

Install-time / support matrix (no app API or migrations):

- **Django >= 5.2** required. Django 4.2 and 5.0 are past end of support.
- **requests >= 2.32.4** required.
- New extra: `pip install nai-security[celery]` (`celery>=5.3,<6`). `[all]` is unchanged.
- Dev extra: pytest-cov, hypothesis, time-machine, responses, fakeredis, model-bakery, mypy, pip-audit.

## 1.12.2

- PyPI / docs / wiki link **NEMATI AI** to https://nemati.ai
- Docs JSON-LD includes Organization + WebSite for search engines

## 1.12.1

- PyPI **Documentation** URL now points at https://nematiai.github.io/nai-security/
- Wiki whitelist example uses `description` (the real `WhitelistedIP` field)

## 1.12.0

Security and honesty fixes (no model/migration break):

- **Breaking if you are behind a reverse proxy:** forwarded headers are ignored unless you set `NAI_SECURITY_TRUST_PROXY_HEADERS`. Default is off so clients cannot spoof IP. *(Historical: a boolean in 1.12.0. It is a **proxy count** as of `2.0.0`, and `X-Real-IP` is no longer read — see above.)*
- Axes cooloff/attempt-expiry now re-read from `SecuritySettings` on each lockout check (multi-worker safe).
- Any active `WhitelistedUser` clears axes lockout on save (not only `exemption_type='all'`).
- `AccessLog` / `AccessFailureLog` stay in admin (only `AccessAttempt` is customized).
- Default bot sync no longer includes `python-requests`, `curl/`, `wget/`, `Go-http-client`.
- `GEOIP_PATH` may be a directory or the `.mmdb` file.
- Classifiers: Django 6.1, Python 3.14.
- Docs: email/domain blocking are helpers; `RateLimitRule` is storage only.

## 1.11.0

Dependency pin updates (no app API break):

- Required: `requests>=2.28`, `geoip2>=5,<6`, `redis>=5,<9`
- Optional: import-export 4.x, unfold >= 0.90, ratelimit >= 4.1
- Axes remains `>=8.3.1,<9`

## 1.10.1

Axes whitelist bypass fixes:

- Whitelisted IPs respected by axes handler
- Any active `WhitelistedUser` bypasses axes (not only `exemption_type='all'`)
- Email login forms work when `USERNAME_FIELD='username'`
- Whitelisted failed logins no longer pollute `AccessAttempt`

## 1.9.1 (breaking)

- `SecurityMiddleware` must be after `AuthenticationMiddleware`
- `NAI_SECURITY_USER_RESOLVER` removed
- User-agent OS/browser detection fixes (Android/iOS/Opera)

## After every upgrade

1. `pip install -U nai-security[...]`
2. `python manage.py migrate`
3. Restart web workers
4. Smoke-test login + one blocked IP/country path
