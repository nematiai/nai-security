# Changelog

## 2026-11-15

| Time | Action | Files | Details | Skill |
|------|--------|-------|---------|-------|
| 13:25 | modified | CLAUDE.md | Rule: no Claude co-author trailers or attribution in commits/PRs | manual |

## 2026-11-12

**1.20.0 — SECURITY: client IP no longer taken from the client-controlled end of X-Forwarded-For.**

| Time | Action | Files | Details | Skill |
|------|--------|-------|---------|-------|
| 12:19 | created | docs/plans/2026-11-12-client-ip-spoofing.md | Plan for the proxy-header fix (#25) | manual |
| 12:19 | modified | nai_security/utils.py, nai_security/apps.py | `NAI_SECURITY_TRUSTED_PROXY_COUNT` replaces `NAI_SECURITY_TRUST_PROXY_HEADERS`; Nth-from-right XFF entry; X-Real-IP dropped; legacy setting fails at `ready()` | manual |
| 12:19 | modified | tests/test_utils.py | Proxy tests rewritten: spoofed leftmost entry, 2-proxy chain, short chain, invalid count, legacy setting | manual |
| 12:19 | modified | pyproject.toml, nai_security/__init__.py, tests/test_dependencies.py | Version 1.20.0 | manual |
| 12:19 | modified | README.md, tools/prepare_docs.py, wiki/Configuration.md, wiki/Upgrading.md | New setting documented, 1.20.0 upgrade note | manual |
| 12:19 | modified | docs/issues.md | Added #25 | manual |

## 2026-11-09

| Time | Action | Files | Details | Skill |
|------|--------|-------|---------|-------|
| 19:52 | created | docs/plans/2026-11-09-admin-package-split.md | Plan for splitting admin.py into a package | manual |
| 19:52 | deleted | nai_security/admin.py | 364-line module over the 200-line limit (#24) | manual |
| 19:52 | created | nai_security/admin/__init__.py, base.py, axes.py, blocking.py, access.py, logs.py, security_settings.py | Same ModelAdmins moved unchanged; registry identical before/after; 292 tests pass | manual |
| 19:52 | modified | docs/issues.md | Linked admin.py split to #24, awaiting approval | manual |

## 2026-09-08

**1.19.0 — SECURITY: whitelist no longer disables brute-force lockout wholesale.**

| Time | Action | Files | Details | Skill |
|------|--------|-------|---------|-------|
| — | modified | nai_security/handlers/axes_integration.py, nai_security/models/whitelisted_user.py, nai_security/migrations/0008_whitelisteduser_lockout_exemption.py | **Any** active `WhitelistedUser` row exempted the user from django-axes lockout, `exemption_type` ignored — so a row scoped to `rate_limit`, `ip_block` or `geo_block` silently disabled brute-force protection. Two sites: `_is_user_active_whitelisted()` filtered on `user`+`is_active` only, and `_reset_axes_lockout()` cleared an existing lockout on save for any active row. Both now require a lockout-covering `exemption_type`. New `lockout` choice added; `all` still covers everything | manual |
| — | modified | tests/test_axes_integration.py, scripts/smoke_100x_lockout.py | Four cases asserted the old bypass and are inverted: `UnifiedWhitelistBypassTest` (`ip_block`, `rate_limit`), `WhitelistAutoResetTest.test_save_with_other_exemption_also_resets`, `RealLockoutBypassTest.test_real_lockout_bypassed_by_user_whitelist_ip_block_exemption`. Smoke Scenario B inverted, B2 added. New positive + expiry cases for `lockout` | manual |
| — | created | LICENSE | MIT text was declared in `pyproject.toml` but no `LICENSE` file existed in the repo, on GitHub, or on PyPI across all 29 prior releases. Added + `license-files` wired | manual |

### UPGRADE WARNING — behaviour change, action may be required

This release **narrows** an exemption. Any existing `WhitelistedUser` row with
`exemption_type` of `rate_limit`, `ip_block` or `geo_block` **loses its lockout
exemption** on upgrade. Rows with `all` are unaffected.

**No data migration backfills these rows** — deliberately. Promoting them to
`lockout` automatically would re-grant the exemption to exactly the rows most
likely to have been wrong, which is the bug this release fixes.

Before upgrading, audit existing rows and promote the ones that genuinely need a
lockout bypass:

```sql
SELECT user_id, exemption_type, is_active, expires_at
FROM security_whitelisted_user WHERE is_active = true;
```

Known affected installs: `captial` (1.13.0) and `nai-integrations` (1.10.0) wire
`DynamicAxesHandler` unconditionally. `health` (1.10.1) sets the handler but gates
the axes backend behind `SECURITY_HARDENING_ENABLED` (default `False`), so it is
dormant unless that flag is on. `pencilly` uses the stock axes handler and is
unaffected.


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
