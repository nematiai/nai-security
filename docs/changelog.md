# Changelog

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
