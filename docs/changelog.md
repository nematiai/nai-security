# Changelog

## 2026-12-05

**2.4.0 — four fixes (cache outage 500s, lost counter hits, alerts never sent, GeoIP from MaxMind) and 17 opt-in defences.** Migration `0013`.

| Time | Action | Files | Details | Skill |
|------|--------|-------|---------|-------|
| — | created | nai_security/cache.py | `SoftCache` wraps the Django cache: any backend error is logged and answered with a miss, so a Redis outage no longer turns every request into a 500. `hit()` (add + incr) and `distinct()` replace read-modify-write counters that lost hits under concurrency | continue |
| — | created | nai_security/alerts.py, nai_security/tasks_extra.py | Auto-block and credential-stuffing alerts by email and Telegram, capped per hour; queued through Celery, sent inline if the broker is down; the bot token never reaches a log | continue |
| — | modified | nai_security/management/commands/download_geoip.py, nai_security/maxmind.py, nai_security/asn.py | MaxMind direct download with licence key and published SHA-256; `--edition ASN`; mirror path kept with a deprecation warning | continue |
| — | created | nai_security/models/blocked_network.py, nai_security/networks.py, nai_security/services/block_policy.py, nai_security/services/auto_blocker.py | `BlockedNetwork` (CIDR) and `CrawlerRange`; in-process network index rebuilt on change; IPv6 auto-blocks cover the `/64`; escalating ban length | continue |
| — | modified | nai_security/middleware/rate_limit.py, nai_security/models/rate_limit_rule.py | 429 carries `Retry-After` and `X-RateLimit-*`; rules keyed by IP, user or header (hashed); sliding window | continue |
| — | created | nai_security/services/feeds.py, nai_security/services/crawler_feeds.py, nai_security/middleware/guards.py, nai_security/crawlers.py | Spamhaus DROP and Tor exits with a feed guard; ai-robots-txt by purpose; verified crawler ranges; fake-crawler and hosting-network checks | continue |
| — | created | nai_security/login_guards.py, nai_security/pwned.py, nai_security/honeypot.py, nai_security/templatetags/ | Credential stuffing (one account, many IPs); HIBP k-anonymity check after login and as a password validator; decoy paths and hidden form field | continue |
| — | created | nai_security/challenge.py, nai_security/edge.py, nai_security/dashboard.py, nai_security/admin/networks.py, nai_security/templates/ | Turnstile challenge for auto-blocked visitors (signed, IP-bound pass); Cloudflare IP Access Rules push; admin dashboard | continue |
| — | created | nai_security/views.py, nai_security/urls.py, nai_security/checks_csp.py, nai_security/checks_hardening.py | CSP report endpoint (size and per-IP caps), `security.txt` view, deploy checks W012–W017 | continue |
| — | modified | pyproject.toml, uv.lock, README.md, tests/test_dependencies.py | Version 2.4.0; `django-import-export>=4.4.6` | continue |
| — | modified | wiki/*.md, wiki/upgrading/2.4.0.md | Docs for every setting and the upgrade notes | continue |
| — | modified | nai_security/middleware/security.py, nai_security/honeypot.py, nai_security/services/auto_blocker.py, nai_security/challenge.py, nai_security/models/blocked_ip.py, nai_security/models/blocked_network.py | Pre-release security review: a hard network block now wins over an exact auto-block (an attacker inside a manual/feed range could earn an auto row and solve the challenge); honeypot traps hit cross-site never block and log as `HONEYPOT_CROSS_SITE`; those rows, CSP reports, challenge passes and breached-password logins no longer count toward auto-blocks (a third-party page could get visitors blocked); the challenge redirect escapes a leading `//`; edge rule and index cleanup moved to `post_delete` so admin bulk deletes run it | security-review |
| — | modified | nai_security/models/{whitelisted_ip,whitelisted_user,blocked_country,allowed_country,blocked_user_agent,rate_limit_rule}.py, nai_security/pwned.py, nai_security/middleware/security.py, nai_security/views.py | Cache clears moved from `Model.delete()` to `post_delete` receivers, so admin "delete selected" and queryset deletes take effect at once instead of after up to 5 minutes (a removed whitelist entry kept bypassing); a block cached by a 2.3.0 worker is re-read during a rolling upgrade; the breached-password receiver no longer fails a login when authenticate() and login() see different request wrappers; a non-numeric `Content-Length` on the CSP endpoint answers 400, not 500; with `sync_ai_crawlers` on, the AI toggles also govern the AI names `sync_bad_bots` added (they were silently skipped) | continue |
| — | created | tests/test_v240_*.py, tests/_v240.py | 104 tests; the fix tests fail on 2.3.0, the review fixes' tests fail without them | continue |

## 2026-12-04

**2.3.0 — deploy check W011 for quantum-vulnerable JWT signing; sealed, signed security log (ML-DSA-65 or HMAC-SHA256).** Migration `0012`.

| Time | Action | Files | Details | Skill |
|------|--------|-------|---------|-------|
| — | created | nai_security/checks_jwt.py, nai_security/checks.py, tests/test_checks_jwt.py | `W011` (Warning): `SIMPLE_JWT`/`NINJA_JWT` `ALGORITHM` or allauth `HEADLESS_JWT_ALGORITHM` (JWT strategy only, default RS256) set to `RS*`/`PS*`/`ES*`/`EdDSA`. `I011` (Info): `allauth.idp.oidc` installed or `OAUTH2_PROVIDER['OIDC_RSA_PRIVATE_KEY']` set; both hardcode RS256. Settings and defaults read from simplejwt 5.5.1, ninja-jwt 5.4.5, allauth 65.23.1, django-oauth-toolkit 3.4.2; deadlines from NIST IR 8547 final (2026-10-27) | continue |
| — | created | nai_security/models/security_log_seal.py, nai_security/migrations/0012_securitylogseal.py, nai_security/log_seal.py, nai_security/log_signing.py | `SecurityLogSeal`: SHA-256 chain over `SecurityLog` rows in id order from row 1 and the genesis digest, one signed checkpoint per batch (≤10,000 rows, rows ≥60 s old) with `created_at` inside the signature, unique `first_id` so concurrent sealers cannot fork the chain. The sealer caches its head outside the database and refuses to seal behind it (`SealChainRolledBack`): deleting the newest seals and rewriting their rows used to get them re-signed. `verify --expect-head` pins the off-host digest; `verify --retention-days` is the auditor's own window, because `log_retention_days` sits in the database an attacker can write. Signers: ML-DSA-65 via `cryptography>=48` (`from_seed_bytes`, context `nai-security-log-seal`; API run on 48.0.0 and 51.0.1) or HMAC-SHA256 (key ≥32 chars). `--public-key` verification accepts ML-DSA seals only. Each seal logs its digest at INFO for an off-host witness | continue |
| — | created | nai_security/management/commands/seal_security_log.py, nai_security/management/commands/verify_security_log.py, nai_security/tasks.py, nai_security/admin/logs.py | `seal_security_log` (`--public-key`), `verify_security_log` (`--public-key`, non-zero exit per problem), task `security.seal_security_log`; read-only seal admin with no delete. `cleanup_security_logs` deletes sealed rows only in whole seals past the cutoff and keeps every seal (deleting the oldest seals with their rows was undetectable) | continue |
| — | modified | nai_security/models/security_settings.py, tests/test_deploy_checks.py | `SecuritySettings.get_settings()` reads the database when the cache is unreachable instead of raising: a cache outage crashed every request and `check --deploy` in containers that reach no Redis | manual |
| — | modified | pyproject.toml, uv.lock, tests/test_dependencies.py | New `pq` extra = `cryptography>=48` (first release whose wheels carry ML-DSA); not in `[all]` | continue |
| — | modified | wiki/Configuration.md, wiki/Management-Commands.md, wiki/Celery-Tasks.md, wiki/Installation.md, wiki/Home.md, README.md, wiki/upgrading/2.3.0.md, wiki/Upgrading.md, mkdocs.yml, nai_security/__init__.py, tests/test_dependency_imports.py | Docs for W011/I011 and the sealed log, including what it does not cover; version 2.3.0 | continue |
| — | created | tests/test_log_signing.py, tests/test_log_seal.py, tests/test_admin.py | Tests: signers, edit/delete/insert/forged-signature/backdated/removed-first-or-middle-seal/garbled-digest detection, rollback refusal, pinned head, settle window, concurrent sealer, retention window, commands, task, admin | continue |

**2.2.0 — opt-in instant IP blocks: leak-path probe and username spray.** Migration `0011`.

| Time | Action | Files | Details | Skill |
|------|--------|-------|---------|-------|
| — | modified | nai_security/services/auto_blocker.py | `AutoBlocker.block_ip()` extracted from `check_and_block_ip` (now its first caller); never blocks loopback or `0.0.0.0` (a misconfigured proxy resolves every client there), and renews a block that expired but was not yet cleaned up — the old check treated it as still blocked | continue |
| — | created | nai_security/models/security_settings.py, nai_security/migrations/0011_securitysettings_auto_block_probes.py, nai_security/admin/security_settings.py | `auto_block_path_probe` (default off), `auto_block_spray_usernames` (default 0 = off), `auto_block_spray_window_minutes` (default 10) | continue |
| — | modified | nai_security/middleware/security.py, nai_security/signals.py | First leak-path request blocks the IP unless the user holds an exemption; `user_login_failed` receiver counts distinct usernames per IP in the cache (SHA-256 prefixes, never the names) and blocks at the threshold. Neither fires for a request another page made the browser send (`Sec-Fetch-Site`): an `<img src="/.env">` on any site would otherwise block every visitor who loads it | continue |
| — | created | Makefile, tools/release.py, tools/release_env.py, tools/release_publish.py, tests/test_release_env.py | `make build-pip`: one command that syncs the venv, refuses a dirty tree or a version already on PyPI, verifies the token, runs the suite, rebuilds this version's artifacts, uploads, then tags `v<version>` and pushes the tag. `run_tests()` shared with `make release` | continue |
| — | modified | pyproject.toml, nai_security/__init__.py, tests/test_dependency_imports.py, uv.lock, mkdocs.yml, wiki/Home.md, wiki/upgrading/2.2.0.md, wiki/Upgrading.md | Version 2.2.0 and its upgrade page | continue |
| — | created | tests/test_auto_block_probes.py, tests/test_admin.py, wiki/Admin-Guide.md | 21 tests (20 rules + admin form shows the fields); admin guide documents the three settings and the proxy prerequisite | continue |

**2.1.0 — SECURITY: a whitelist row no longer disables brute-force lockout wholesale.** Port of `02fdef7` (1.19.0 line, never released) onto 2.0.0.

| Time | Action | Files | Details | Skill |
|------|--------|-------|---------|-------|
| — | modified | nai_security/handlers/axes_integration.py, nai_security/models/whitelisted_user.py | Any active `WhitelistedUser` row exempted the user from django-axes lockout and cleared an existing lockout on save, `exemption_type` ignored. Both sites now require `lockout` or `all`; the handler delegates to `WhitelistedUser.is_whitelisted(check_type='lockout')` | manual |
| — | created | nai_security/migrations/0010_whitelisteduser_lockout_exemption.py | New `lockout` choice. **No backfill** — `rate_limit`/`ip_block`/`geo_block` rows lose their lockout bypass; audit SQL in `wiki/upgrading/2.1.0.md` | manual |
| — | modified | tests/test_axes_unified_whitelist.py, tests/test_axes_whitelist.py, tests/test_axes_lockout.py, scripts/smoke_100x_lockout.py | Old-bypass assertions inverted (ip_block, rate_limit, reset-on-save, real lockout); new `lockout`, `geo_block` and expired-row cases; smoke Scenario B inverted, B2 added | manual |
| — | modified | pyproject.toml, uv.lock, tests/test_dependencies.py | `django-axes` widened to `>=8.3.1,<10` (9.1.0); dev floors raised to current (pytest 9.2, pytest-randomly 5.1, mutmut 3.10, packaging 26.4, mkdocs-material 9.8); lock refreshed — Django 6.1.4, celery 5.7.0, redis 8.2.0, unfold 0.111.0. `django-import-export` floor 4.0 → 4.3.2 and `tablib>=3.10.0` in the extra: pip-audit on the floor set found tablib 3.5.0 (PYSEC-2026-3702 / CVE-2026-9318, stored XSS in HTML export), pinned exactly by import-export < 4.3.2. pip-audit: no known vulnerabilities at latest or floors | packages-upgrade |
| — | modified | nai_security/admin/base.py, tests/test_tasks.py | axes 9 ships `py.typed`: typed `axes_reset = None` fallback; the Celery shim test restores the module instead of reloading it twice (celery 5.7 `DuplicateTaskNameWarning`) | packages-upgrade |
| — | modified | README.md, wiki/Upgrading.md, tools/release_env.py, tools/release.py, tools/release_publish.py, tests/test_release_env.py | Upgrade notes live in one file, `wiki/Upgrading.md`; README links to it. README-only 2.0.0 notes (signatures, passive scan, W009, empty allowlist, `RateLimitRule` enforcement) moved over. `make release` writes notes there, and its version-test path now points at `tests/test_dependency_imports.py` (was a file without the assert, so the bump silently skipped it) | manual |
| — | created | wiki/upgrading/*.md, wiki/Upgrading.md, tools/prepare_docs.py, tools/publish_wiki.py, tools/release.py, tools/release_env.py, tools/release_publish.py, mkdocs.yml, README.md, tests/test_release_env.py, tests/test_prepare_docs.py | Upgrade notes split into one page per version (`wiki/upgrading/<version>.md`, 15 pages, body lines verified identical); `wiki/Upgrading.md` is now the index. Docs build copies the subfolder and resolves `[[2.1.0]]` relative to each page; `make wiki` publishes the pages flat (GitHub wikis have no folders) and refuses duplicate filenames; `make release` writes `wiki/upgrading/<version>.md` and links it at the top of the index | manual |
| — | created | nai_security/py.typed | PEP 561 marker: `package-data` declared it since 1.0.0 but the file never existed, so no wheel shipped it and type checkers treated the package as untyped. mypy is clean on the package | manual |

## 2026-10-14

| Time | Action | Files | Details | Skill |
|------|--------|-------|---------|-------|
| 17:28 | modified | pyproject.toml, tests/test_dependencies.py, tests/test_dependency_imports.py | Security floors: Django `>=5.2.18,<7`, requests `>=2.33.0,<3`, celery `>=5.6.0,<6`; django-unfold `<1`; ruff 0.17; dev/docs floors raised to current releases | packages-upgrade |
| 17:28 | modified | pyproject.toml, README.md, wiki/Installation.md, wiki/Upgrading.md | `redis` moved from core to the `[redis]` extra (part of `[all]`); `[ratelimit]` extra removed (never imported); unused dev deps dropped: hypothesis, time-machine, responses, fakeredis, model-bakery, black, pytest-xdist | packages-upgrade |
| 17:28 | created | uv.lock, Makefile, .gitignore | uv dev setup (`uv sync --all-extras`); `make test-floors` runs the suite on Python 3.11 at the lowest declared versions; build + twine in the dev extra | packages-upgrade |
| 17:28 | modified | nai_security/apps.py, nai_security/handlers/axes_integration.py, tests/test_axes_startup.py | Axes cooloff/expiry load on the first request instead of in `ready()` — no database query during app initialization | packages-upgrade |
| 17:28 | modified | nai_security/tasks.py, tests/test_tasks.py | `passthrough_task` shim is tested directly, so the suite passes with Celery installed | packages-upgrade |
| 17:28 | modified | 80 files, nai_security/user_agent.py | ruff 0.17 clean (config for Django/test/tooling idioms; broad excepts now log tracebacks) and `ruff format` (line length 120, quotes preserved); `parse_user_agent` moved to `user_agent.py`, still importable from `utils` | packages-upgrade |
| 17:37 | modified | nai_security/admin/*.py | mypy clean (18 → 0): `@admin.display` / `@admin.action` replace `.short_description`; typed `IMPORT_EXPORT_BASES`; `type: ignore` only where mypy cannot express optional bases | manual |
| 17:37 | created | nai_security/checks_csp.py, tests/test_checks_csp.py, nai_security/checks.py | Deploy check `nai_security.W010`: on Django 6.0+ warns when no Content-Security-Policy is sent (middleware missing or `SECURE_CSP`/`SECURE_CSP_REPORT_ONLY` empty); silent on 5.2 and with django-csp | manual |

## 2026-09-05

| Time | Action | Files | Details | Skill |
|------|--------|-------|---------|-------|
| 09:00 | created | nai_security/signatures.py, tests/test_signatures.py, tests/test_middleware_signatures.py | Injection signatures: six SQLi classes + NoSQL/GraphQL/LDAP/XPath/SSTI/XXE/HQL, matched on query string, form body, cookies, UA and Referer. Percent-decoded up to 3x and `/* */`-stripped so tamper-style obfuscation still matches. **Log-only by default.** sqlmap items 2/3/6/39 | manual |
| 09:00 | created | nai_security/middleware/passive.py, tests/test_passive.py | `PassiveScanMiddleware` (opt-in): internal IPs, DBMS errors, stack traces, private keys, secrets in HTML comments, missing security headers. Never blocks, never edits the response, skips streaming. ZAP 3/17/33, TIDoS 57/88, w3af 7/15/35/36, sqlmap 21 | manual |
| 09:00 | created | nai_security/checks_files.py, tests/test_checks_files.py | `W009` — `robots.txt` `Disallow:` entries naming the admin or a perimeter-blocked path. TIDoS item 35 | manual |
| 09:00 | created | nai_security/migrations/0009_signature_and_passive_scan.py | Three `SecuritySettings` toggles + `AlterField` on `SecurityLog.action` for the two new choices (same reason as `0007`) | manual |
| 09:00 | modified | nai_security/middleware/security.py, models/security_log.py, models/security_settings.py, admin/security_settings.py, admin/logs.py | Wire signatures into the middleware chain after path blocking; `SIGNATURE_MATCH` + `PASSIVE_ALERT` actions, severities, admin fieldsets and colours | manual |
| 09:00 | modified | nai_security/tasks.py | `generate_security_report` rolls up the new alerts by rule id (`top_alerts`). ZAP item 18 — JSON only; SARIF is GitHub code scanning, which is `.github/**` | manual |
| 09:00 | modified | design/features/implement.md | Catalog reconciled: 91 rows verdicted, then 12 live rows worked. TIDoS 39 / w3af 32 (SSL certificate) recorded **no-op** — TLS terminates at nginx, Django never sees the certificate | manual |

## 2026-08-31

| Time | Action | Files | Details | Skill |
|------|--------|-------|---------|-------|
| 07:00 | modified | nai_security/checks.py, tests/test_checks.py | 1.18.0: `W005` `ALLOWED_HOSTS` wildcard (Django's `W020` only catches an empty list) and `W006` open CORS. TIDoS items 87/77. Items 89/37 triaged out — Django already 405s TRACE and handles OPTIONS | manual |
| 06:00 | modified | nai_security/paths.py, tests/test_utils.py | 1.17.0: extension-based blocking — backup/editor leftovers, dumps, key material, non-Django scripts; archives only at the site root. TIDoS items 47/48/49/53 | manual |
| 06:00 | modified | tests/conftest.py | Autouse cache-clear fixture — `TestCase` rolls back the DB but not the cache, so a mutated `SecuritySettings` singleton leaked between tests. Reproduced at `--randomly-seed=113`, green with the fixture | manual |
| 05:00 | created | nai_security/middleware/headers.py, tests/test_headers.py | 1.16.0: `ResponseHeaderMiddleware` strips `Server`/`X-Powered-By`/`X-Runtime` and similar; `NAI_SECURITY_STRIP_HEADERS` overrides the default list. Nikto item 13 (information disclosure) | manual |
| 05:00 | modified | nai_security/checks.py, nai_security/middleware/__init__.py | Check `W004` warns when the middleware is absent; export the new class | manual |
| 04:00 | created | nai_security/checks.py, tests/test_checks.py | 1.15.0: Nikto items 11/12/25 as `deploy`-tagged checks — `W001` route the middleware blocks, `W002` default admin prefix, `W003` Django-served static with `DEBUG=False`. Follows `include()`; returns nothing rather than crashing on an unloadable `ROOT_URLCONF` | manual |
| 04:00 | modified | nai_security/apps.py, README.md, wiki/Configuration.md | Register in `ready()`; document the three IDs and `--fail-level WARNING` | manual |

| Time | Action | Files | Details | Skill |
|------|--------|-------|---------|-------|
| 03:10 | modified | nai_security/admin.py | 1.14.1: `IMPORT_EXPORT_BASES` tuple — without `django-import-export` the fallback declared `ModelAdmin` twice, raising `TypeError: duplicate base class` on a bare install | manual |
| 03:10 | modified | nai_security/admin.py, apps.py, signals.py, handlers/__init__.py | Gate axes on `apps.is_installed('axes')` — axes installed but absent from `INSTALLED_APPS` raises `RuntimeError`, which `except ImportError` never caught | manual |
| 03:10 | modified | tests/test_admin.py | `BareInstallTest` — imports the admin in a subprocess with `import_export`/`unfold` blocked; the suite installs `[all,dev]` so this branch was never exercised | manual |
| 03:10 | modified | README.md, wiki/Installation.md | An extra installed without its app in `INSTALLED_APPS` is safe; the reverse is fatal | manual |

## 2026-08-30

| Time | Action | Files | Details | Skill |
|------|--------|-------|---------|-------|
| 16:26 | created | nai_security/paths.py, nai_security/migrations/0006_securitysettings_path_blocking_enabled.py | Nikto dangerous-path catalog: `is_dangerous_path()` + `SecuritySettings.path_blocking_enabled` (default on) | /audit recheck |
| 16:26 | modified | nai_security/middleware/security.py, nai_security/models/security_log.py, nai_security/models/security_settings.py, nai_security/admin.py | `PATH_BLOCK` 403 + log after the UA check; admin toggle; action colour + `medium` severity | /audit recheck |
| 17:10 | modified | nai_security/paths.py | Normalize (`posixpath.normpath` + collapse `//`) before matching — closes the `//.git/config` and `/./.git/config` bypass; replaced the enumerated dotfile list with a dot-segment rule, `/.well-known/` allow-listed | /audit reapply |
| 17:10 | modified | pyproject.toml, nai_security/__init__.py, mkdocs.yml, README.md, wiki/Home.md, wiki/Upgrading.md, tools/prepare_docs.py, tests/test_dependencies.py | 1.14.0 release: Path Blocking feature + upgrade notes | /audit reapply |
| 17:10 | modified | .gitignore | Ignore `design/` (was only `design/audit/` + `design/plan/`) | /audit reapply |
| 17:15 | created | nai_security/migrations/0007_alter_securitylog_action.py | `AlterField` on `SecurityLog.action` — adding the `PATH_BLOCK` choice alters migration state, so `0006` alone left `makemigrations --check` dirty | /audit reapply |
| 18:40 | created | tests/test_tasks.py, tests/test_sync_services.py, tests/conftest.py | Celery task + sync-service coverage (78.15% -> 85.05%); `mock`/`real` markers registered and auto-applied | /test-suite |
| 18:40 | modified | pyproject.toml, tox.ini | Dev extra adds `pytest-randomly` (S1 isolation), `pytest-xdist` (S6 parallel-safety check), `mutmut` (mutation gate) — all three are manual hygiene gates, no lane runs them yet; coverage gate moved to the tox command so targeted `pytest <file>` runs are not failed by a partial-coverage threshold | /test-suite |
| 19:20 | modified | nai_security/paths.py | `/.well-known/` allow-list no longer shelters a nested dotfile (`/.well-known/.git/config` now blocked) | /audit reapply |
| 19:20 | modified | tests/test_utils.py | Regression guards for the repeated-slash collapse on non-dot prefixes (`//server-status`) and for the `.well-known` subtree | /audit reapply |

## 2026-08-20

| Time | Action | Files | Details | Skill |
|------|--------|-------|---------|-------|
| 01:54 | modified | pyproject.toml, nai_security/__init__.py | 1.13.0: Django >=5.2, requests >=2.32.4, celery extra, expanded dev extra (pytest-cov, hypothesis, time-machine, responses, fakeredis, model-bakery, mypy, pip-audit), ruff S + coverage/mypy tool config | manual |
| 01:54 | modified | tests/test_dependencies.py | Contract tests for Django 5.2 floor, requests 2.32.4, celery extra, new dev tools, dropped 4.2/5.0 classifiers | manual |
| 01:54 | modified | README.md, wiki/Home.md, wiki/Installation.md, wiki/Upgrading.md, wiki/Celery-Tasks.md, tools/prepare_docs.py, mkdocs.yml, overrides/main.html | Docs for 1.13.0 support matrix, extras, testing/audit commands; MkDocs extra.version + JSON-LD softwareVersion | manual |
| 01:59 | modified | mkdocs.yml, overrides/main.html, tools/prepare_docs.py, docs/assets/, .github/workflows/docs.yml | NEMATI AI logo + favicon on MkDocs (from nemati.ai); logo links to https://nemati.ai | manual |
| 21:28 | modified | mkdocs.yml | Hide Material for MkDocs generator mark (`extra.generator: false`) | manual |

## 2026-05-02

| Time | Action | Files | Details | Skill |
|------|--------|-------|---------|-------|
| 22:10 | modified | nai_security/handlers/axes_integration.py | Replaced `is_already_locked` with `is_locked` (axes 8.x rename), added `is_allowed` override, used `axes.helpers.get_client_username` so DRF/JSON logins bypass lockout when whitelisted | manual |
| 22:11 | modified | nai_security/admin.py | Re-registered `AccessAttempt` with custom `AccessAttemptAdmin` and `unlock_selected` bulk action calling `axes.utils.reset` | manual |
| 22:11 | modified | nai_security/models/whitelisted_user.py | `WhitelistedUser.save()` now calls `axes.utils.reset(username=...)` when `is_active=True` and `exemption_type='all'` to actively clear active lockout | manual |
| 22:11 | modified | tests/test_axes_integration.py | Added `WhitelistBypassTest` (4 cases) and `WhitelistAutoResetTest` (3 cases) | manual |
| 22:30 | modified | pyproject.toml | Bumped `django-axes` requirement to `>=8.3.1,<9.0` | manual |
| 22:30 | created | docs/issues.md | Tracked 3 fixed + 2 outstanding issues | manual |
| 22:30 | created | docs/changelog.md | Initial changelog | manual |
| 23:10 | modified | nai_security/signals.py | Fixed multi-country detection: `timezone.now().date()` → `timezone.localdate()` to match `__date` lookup TZ behavior | manual |
