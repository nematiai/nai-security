# Celery Tasks

Celery is optional. Install it with:

```bash
pip install "nai-security[celery]"
```

That pulls `celery>=5.6.0,<6`. `[all]` does not include Celery. Without Celery the task functions stay plain
functions that nothing schedules, and alerts are sent inline instead of queued.

Suggested beat schedule:

```python
from celery.schedules import crontab

CELERY_BEAT_SCHEDULE = {
    "security-auto-blocks": {
        "task": "security.process_auto_blocks",
        "schedule": crontab(minute="*/5"),
    },
    "security-cleanup-expired": {
        "task": "security.cleanup_expired_blocks",
        "schedule": crontab(minute=0, hour="*"),
    },
    "security-seal-logs": {
        "task": "security.seal_security_log",
        "schedule": crontab(minute="*/15"),
    },
    "security-cleanup-logs": {
        "task": "security.cleanup_security_logs",
        "schedule": crontab(minute=30, hour=3),
    },
    "security-sync-lists": {  # daily (drop day_of_week) when a feed is on
        "task": "security.sync_security_lists",
        "schedule": crontab(minute=0, hour=0, day_of_week=0),
    },
    "security-daily-report": {
        "task": "security.generate_security_report",
        "schedule": crontab(minute=0, hour=6),
    },
    "security-edge-push": {  # only with push_blocks_to_edge
        "task": "security.push_edge_blocks",
        "schedule": crontab(minute="*/5"),
    },
    "security-flush-block-counts": {
        "task": "security.flush_block_counts",
        "schedule": crontab(minute="*/15"),
    },
    "security-expire-unverified": {  # only with unverified_expiry_enabled
        "task": "security.expire_unverified_accounts",
        "schedule": crontab(minute=10),
    },
    "security-sweep-account-risk": {  # only with auto_response_enabled
        "task": "security.sweep_account_risk",
        "schedule": crontab(minute="*/15"),
    },
}
```

## What they do

| Task | Purpose |
|------|---------|
| `security.process_auto_blocks` | Evaluate recent events and auto-block IPs/countries |
| `security.cleanup_expired_blocks` | Deactivate expired temporary blocks |
| `security.cleanup_security_logs` | Delete `SecurityLog` rows older than `SecuritySettings.log_retention_days` (default 90; `0` keeps everything), in batches; with seals, only rows of whole seals past the cutoff (seals are kept) |
| `security.seal_security_log` | Sign new `SecurityLog` rows into the tamper-evident seal chain (needs a signing key, see [[Configuration]]); returns `{'sealed': n}` or `{'error': ...}` |
| `security.sync_security_lists` | Refresh disposable domains, bad bots, and the enabled feeds (AI crawlers, crawler ranges, Spamhaus DROP, Tor exits). Run daily when a feed is on |
| `security.push_edge_blocks` | Mirror blocks to Cloudflare and lift expired ones; returns `{'created': n, 'removed': n}` |
| `security.send_security_alert` | Deliver one alert by email / Telegram; queued by the package, not scheduled |
| `security.remove_edge_rule` | Delete the Cloudflare rule of a deleted block; queued by the package, not scheduled |
| `security.generate_security_report` | Last-24-hour summary (same numbers as the admin dashboard) |
| `security.flush_block_counts` | Persist buffered `BlockedUserAgent` / `RateLimitRule` block counts; returns `{'flushed': n}` |
| `security.expire_unverified_accounts` | Deactivate accounts never verified within `unverified_expiry_hours` (dry-run aware, never deletes); returns a status, see [[Automated-Account-Response]] |
| `security.sweep_account_risk` | Re-score accounts that signed up within `risk_sweep_days`; alert or lock per the thresholds; returns `{'status': 'success', 'scanned': n, 'acted': n}`, or `disabled` / `no-is_active` / `no-date_joined` |

Tune thresholds in **SecuritySettings** before enabling aggressive auto-block.
