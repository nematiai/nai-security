# Issues

## 2026-11-12

- [ ] Client IP taken from client-controlled leftmost `X-Forwarded-For` entry; spoofing `127.0.0.1` or a whitelisted IP skips all middleware checks — `nai_security/utils.py:73` — priority: high — fixed in 1.20.0, awaiting approval — #25
- [ ] Hardcoded loopback skip and `REMOTE_ADDR or '127.0.0.1'` fallback silently disable the middleware when the proxy count is misconfigured — `nai_security/middleware/security.py:88`, `nai_security/utils.py` — priority: med

## 2026-05-02

- [x] Whitelisted users still hit 423 lockout via DRF/JSON logins — `nai_security/handlers/axes_integration.py:104` — priority: high — fixed via `_resolve_username` using `axes.helpers.get_client_username`
- [x] `AccessAttempt` admin unregistered with no replacement — no UI to unlock locked accounts — `nai_security/admin.py:23` — priority: high — fixed via `AccessAttemptAdmin` + `unlock_selected` action calling `axes.utils.reset`
- [x] Adding user to `WhitelistedUser` does not clear active axes lockout — `nai_security/models/whitelisted_user.py:50` — priority: high — fixed via `_reset_axes_lockout` on save when `exemption_type='all'`
- [ ] `nai_security/admin.py` is 368 lines — exceeds 200-line hard limit in `workflow.md` — priority: med — split into `nai_security/admin/` package (7 files, max 96 lines), awaiting approval — #24
- [x] Multi-country detection broken across midnight-UTC due to TZ-aware `__date` lookup — `nai_security/signals.py:45` — priority: high — fixed by switching `timezone.now().date()` to `timezone.localdate()`
