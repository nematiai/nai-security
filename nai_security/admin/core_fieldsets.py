CORE_FIELDSETS = (
    (
        "Feature Toggles",
        {
            "fields": (
                "country_blocking_enabled",
                "country_whitelist_mode",
                "ip_blocking_enabled",
                "email_blocking_enabled",
                "domain_blocking_enabled",
                "user_agent_blocking_enabled",
                "path_blocking_enabled",
                "login_history_enabled",
            )
        },
    ),
    (
        "Injection Signatures",
        {
            "fields": ("signature_detection_enabled", "signature_blocking_enabled", "signature_exempt_paths"),
            "description": "Blocking off = log only. Watch SecurityLog for SIGNATURE_MATCH before turning it on.",
        },
    ),
    (
        "Passive Response Scan",
        {
            "fields": ("passive_scan_enabled",),
            "description": "Needs nai_security.middleware.PassiveScanMiddleware in MIDDLEWARE.",
        },
    ),
    (
        "Axes Login Protection",
        {
            "fields": (
                "max_login_attempts",
                "axes_cooloff_minutes",
                "axes_attempt_expiry_enabled",
            )
        },
    ),
    (
        "Auto-Block IP Settings",
        {
            "fields": (
                "auto_block_ip_threshold",
                "auto_block_ip_window_hours",
                "auto_block_ip_duration_hours",
                "auto_block_path_probe",
                "auto_block_spray_usernames",
                "auto_block_spray_window_minutes",
                "auto_block_escalation_factor",
                "auto_block_max_duration_hours",
                "challenge_auto_blocks",
                "push_blocks_to_edge",
            )
        },
    ),
    (
        "Cloudflare: Private Pages and Origin",
        {
            "fields": ("private_paths", "access_team_domain", "access_audiences", "cloudflare_only"),
            "description": "Set the pages up in Cloudflare Access first, then list them here. The server checks the "
            "same sign-in, so a request sent straight to it is refused too. Needs nai-security[access].",
        },
    ),
    (
        "Feeds",
        {
            "fields": (
                "sync_spamhaus_drop",
                "sync_tor_exits",
                "sync_ai_crawlers",
                "block_ai_training",
                "block_ai_search",
                "block_ai_assistants",
                "verify_crawlers",
            ),
            "description": "Applied by the sync_security_lists task; run it daily. Spamhaus DROP data "
            "© The Spamhaus Project; ai-robots-txt list under the MIT licence.",
        },
    ),
    (
        "Login Attacks",
        {
            "fields": (
                "credential_stuffing_ips",
                "credential_stuffing_window_minutes",
                "check_pwned_passwords",
                "flag_hosting_logins",
                "hosting_blocked_paths",
            ),
        },
    ),
    (
        "Scrapers",
        {
            "fields": (
                "scraper_exempt_paths",
                "block_scraper_tools",
                "block_hosting_pages",
                "page_views_per_minute",
            ),
            "description": "Pages only: list the paths servers and apps call first. Watch the HOSTING_BLOCK, "
            "SCRAPER_BLOCK and PAGE_FLOOD rows in the security log after turning a rule on.",
        },
    ),
    (
        "AI Attack Agents",
        {
            "fields": (
                "agentic_detection_enabled",
                "agentic_auto_block",
                "rotating_probe_ips",
                "rotating_probe_window_minutes",
            ),
            "description": "Indicators from ThreatDefence/agentic-attack-detections (MIT), refreshed per release.",
        },
    ),
    (
        "Honeypots",
        {"fields": ("honeypot_paths", "honeypot_field_enabled", "honeypot_auto_block")},
    ),
    (
        "Auto-Block Country Settings",
        {
            "fields": (
                "auto_block_country_enabled",
                "auto_block_country_threshold",
                "auto_block_country_window_hours",
            )
        },
    ),
    (
        "Login Anomaly Detection",
        {
            "fields": (
                "alert_on_new_country",
                "alert_on_new_ip",
                "max_countries_per_day",
            )
        },
    ),
    (
        "Sync Settings",
        {
            "fields": ("sync_disposable_domains", "sync_bad_bots", "last_sync_at"),
        },
    ),
    (
        "Log Retention",
        {
            "fields": ("log_retention_days",),
        },
    ),
    (
        "Notifications",
        {
            "fields": ("notify_on_auto_block", "notification_email", "telegram_notifications"),
        },
    ),
)
