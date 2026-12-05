# Celery Tasks

Celery is optional. Install it with:

```bash
pip install "nai-security[celery]"
```

That pulls `celery>=5.6.0,<6`. Without Celery, task callables are no-ops / unused. `[all]` does not include Celery.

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

Tune thresholds in **SecuritySettings** before enabling aggressive auto-block.
