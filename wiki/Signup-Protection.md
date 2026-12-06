# Signup Protection

Signup bots rotate IPs, so a per-IP limit never trips. These helpers count what the bots share instead: one
clock for every signup, and often one email domain. They also verify a CAPTCHA token server-side and refuse
domains that cannot receive mail.

Your signup code calls them. Nothing here renders a widget, reads your forms or creates accounts. Every toggle
lives in Django admin → **Security Settings** (fieldsets *Signup Protection* and *CAPTCHA and Email Domains*)
and starts off.

## Host API

```python
from nai_security.signup import (
    VelocityDecision,
    captcha_required,
    check_signup_velocity,
    is_undeliverable_domain,
    record_signup_attempt,
    verify_captcha,
)

decision = check_signup_velocity(email, ip)  # ALLOW / CAPTCHA / BLOCK; reads the counters only
refused = decision == VelocityDecision.BLOCK or is_undeliverable_domain(email)
if not refused and captcha_required(decision):
    refused = not verify_captcha(token, ip).success
created = not refused and create_account(email)  # your own code
record_signup_attempt(email, ip, success=created)  # once per attempt, refused ones included
```

| Function | Returns | Notes |
|----------|---------|-------|
| `check_signup_velocity(email, ip)` | `VelocityDecision` | `ALLOW`, or the configured action while a limit is reached. Fails open: a broken cache allows the signup |
| `record_signup_attempt(email, ip, success)` | `None` | Counts one attempt toward every limit. Call it for refused attempts too: a wave your blocklist stops is still a wave. Never raises |
| `captcha_required(decision=None)` | `bool` | `captcha_enabled` and either `captcha_mode = always`, or `on_velocity` with a `CAPTCHA` decision |
| `verify_captcha(token, ip=None)` | `CaptchaResult` | `success`, `error_codes`, `unavailable`, `misconfigured` |
| `is_undeliverable_domain(email)` | `bool` | No domain, a reserved name, or (with `mx_check_enabled`) no mail server |

`BlockedEmail.is_email_blocked(email)` and `BlockedDomain.is_domain_blocked(email)` (in `nai_security.models`)
check the admin block lists; see *Email domains* below.

## Velocity

`signup_velocity_enabled` turns on two limits, both counted across every IP:

| Limit | Fields | Counts |
|-------|--------|--------|
| Global | `signup_global_limit`, `signup_global_window_minutes` | Every signup attempt. `0` turns it off |
| Per domain | `signup_domain_limit`, `signup_domain_window_minutes` | Attempts per email domain. `0` turns it off |

- **Sliding window.** Counters sit in aligned cache windows; the estimate adds the share of the previous window
  still inside the period, so a burst across a window boundary is not split in two. Use a shared cache (Redis):
  on `LocMemCache` each worker counts alone.
- **Allowlist.** `signup_domain_allowlist` (one domain a line; Gmail, Outlook, iCloud and other large providers
  out of the box) is never domain-limited or auto-blocked. Those signups still count toward the global limit.
- **Registrable domain.** With `pip install "nai-security[psl]"` the per-domain limit counts the registrable
  domain from the Public Suffix List, so `x1.evil.io` and `x2.evil.io` share the `evil.io` counter. Without it,
  the exact domain is counted.
- **Action.** `signup_velocity_action` is `require_captcha` (returns `CAPTCHA`) or `block` (returns `BLOCK`).
- **Logging.** Each attempt checked while a limit is reached logs `SIGNUP_VELOCITY` with the counts and the
  domain, never the address. `SIGNUP_VELOCITY` does not count toward the IP auto-blocker: it is written for
  every IP while a limit is tripped. One alert goes out per limit per window, and one more if the domain is
  auto-blocked later in it.

### Domain auto-block

With `signup_auto_block_domain`, a domain that trips its limit is added to Blocked Domains as `spam`, but only
once `signup_auto_block_min_ips` (default 3) different IPs signed up with it in the window. One busy school or
office behind one address is never blocked. An IPv6 client counts as one IP per `NAI_SECURITY_IPV6_PREFIX`.

- `include_subdomains` is set only when `[psl]` identified the registrable domain, so the row blocks `evil.io`
  and every subdomain of it.
- Without `[psl]`, or when the domain is itself a public suffix (`co.uk`), only that exact domain is blocked.
- An existing row for the domain, active or not, is left as it is.
- Allowlisted domains are never auto-blocked.
- An auto-blocked domain is refused only while **Domain Blocking** (`domain_blocking_enabled`) is on.

## CAPTCHA

`verify_captcha` checks a token server-side. The widget is yours to render; the client sends its token
(Turnstile names the field `cf-turnstile-response`).

- **Provider.** `NAI_SECURITY_CAPTCHA_PROVIDER=turnstile` uses Cloudflare Turnstile siteverify with
  `NAI_SECURITY_TURNSTILE_SECRET_KEY`. The secret comes from Django settings, never the database. The token is
  never logged.
- **Retries.** `NAI_SECURITY_CAPTCHA_TIMEOUT` seconds per request and `NAI_SECURITY_CAPTCHA_RETRIES` retries,
  only on network errors, 5xx, `internal-error` and an unreadable body. Every retry reuses one idempotency key,
  so Turnstile never refuses a retry as a duplicate.
- **Hostnames.** `NAI_SECURITY_CAPTCHA_HOSTNAMES` (comma list, exact match) limits which sites' tokens count; a
  token solved elsewhere fails with `hostname-mismatch`. Empty accepts any site.

| Outcome | Result | Logged |
|---------|--------|--------|
| The visitor failed (bad, expired or missing token, wrong hostname) | `success=False` | `CAPTCHA_FAIL`; counts toward the IP auto-blocker |
| The provider is down (network, 5xx, `internal-error` after every retry) | `success=captcha_fail_open`, `unavailable=True` | A warning |
| Our configuration is wrong (no or invalid secret, `bad-request`, an HTTP 4xx, a provider that fails to load or raises) | Always `success=False`, `misconfigured=True` | An error; never `CAPTCHA_FAIL` |

`captcha_fail_open` is off: an outage fails closed. A configuration error fails closed whatever it says.

**Custom provider.** Set `NAI_SECURITY_CAPTCHA_PROVIDER` to the dotted path of a class. It is created with no
arguments and its `verify(token, ip)` returns a `nai_security.signup.CaptchaResult`. Return `unavailable=True`
for an outage so `captcha_fail_open` applies. `nai_security.W021` reports a path that cannot be imported.

## Email domains

| Check | Field | Refuses |
|-------|-------|---------|
| Reserved names | `reject_reserved_domains` | `example.com`, `example.net`, `example.org` and anything under `.test`, `.example`, `.invalid`, `.localhost` (RFC 2606 / 6761) |
| MX | `mx_check_enabled` | A domain that does not exist, has no MX and no address record, or publishes a Null MX (RFC 7505) |
| Block list | `domain_blocking_enabled` | A Blocked Domains row for the domain, or for a parent with `include_subdomains` ticked |

`BlockedDomain.is_domain_blocked(email)` applies all three, each behind its own toggle. The reserved and MX
checks apply even while Domain Blocking is off. `is_undeliverable_domain(email)` always treats a reserved name
as undeliverable, and adds the MX check when it is on.

The MX check needs `pip install "nai-security[dns]"`. Without dnspython every domain passes and a warning is
logged. A lookup waits `NAI_SECURITY_MX_TIMEOUT` seconds; a timeout or resolver failure lets the address
through. Definite answers are cached for `NAI_SECURITY_MX_CACHE_SECONDS`.

A Blocked Domains row matches that exact domain unless `include_subdomains` is ticked. A parent row never
matches at the bare top-level label (`io`).

## With django-allauth

Put the checks in a form named by `ACCOUNT_SIGNUP_FORM_CLASS`, not in an adapter's `clean_email`: allauth calls
`clean_email` for password resets and social emails too. The README has the complete form, tested against
allauth in `tests/allauth/`:
[Automated Account Response](https://github.com/nematiai/nai-security#automated-account-response).

Every allauth signup is also scored for risk; see [[Automated-Account-Response]].

## Settings

| Setting | Used for |
|---------|----------|
| `NAI_SECURITY_TURNSTILE_SECRET_KEY` | Turnstile siteverify secret (shared with the auto-block challenge) |
| `NAI_SECURITY_CAPTCHA_PROVIDER` | `turnstile` or your provider class |
| `NAI_SECURITY_CAPTCHA_TIMEOUT` | Siteverify timeout, seconds |
| `NAI_SECURITY_CAPTCHA_RETRIES` | Retries on outages |
| `NAI_SECURITY_CAPTCHA_HOSTNAMES` | Sites whose tokens count |
| `NAI_SECURITY_MX_TIMEOUT` | MX lookup timeout, seconds |
| `NAI_SECURITY_MX_CACHE_SECONDS` | MX answer cache |
| `NAI_SECURITY_IPV6_PREFIX` | IPv6 prefix counted as one IP for `signup_auto_block_min_ips` |

All are required and set in `.env`. Format and recommended values: [[Configuration]] → *Django settings*.

## Deploy checks

| ID | Flags |
|----|-------|
| `nai_security.W018` | `captcha_enabled` with the Turnstile provider but no `NAI_SECURITY_TURNSTILE_SECRET_KEY`: every check fails closed |
| `nai_security.W020` | `mx_check_enabled` without dnspython: every domain passes |
| `nai_security.W021` | `NAI_SECURITY_CAPTCHA_PROVIDER` cannot be imported |

Next: [[Automated-Account-Response]] · [[Admin-Guide]]
