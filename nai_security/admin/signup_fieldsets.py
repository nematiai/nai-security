SIGNUP_FIELDSETS = (
    (
        "Signup Protection",
        {
            "fields": (
                "signup_velocity_enabled",
                ("signup_global_limit", "signup_global_window_minutes"),
                ("signup_domain_limit", "signup_domain_window_minutes"),
                "signup_domain_allowlist",
                "signup_velocity_action",
                ("signup_auto_block_domain", "signup_auto_block_min_ips"),
            ),
            "description": "Counts signups across every IP. Takes effect only where your signup code calls "
            "nai_security.signup.check_signup_velocity and record_signup_attempt. Auto-blocked domains "
            "are refused only while Domain Blocking is on.",
        },
    ),
    (
        "CAPTCHA and Email Domains",
        {
            "fields": (
                ("captcha_enabled", "captcha_mode", "captcha_fail_open"),
                ("altcha_cost", "altcha_expire_minutes"),
                ("reject_reserved_domains", "mx_check_enabled"),
            ),
            "description": "CAPTCHA takes effect only where your signup code calls nai_security.signup.verify_captcha; "
            "the secret stays in Django settings. The domain checks refuse signups even while Domain Blocking is off.",
        },
    ),
)

RESPONSE_FIELDSETS = (
    (
        "Automated Account Response",
        {
            "fields": (
                ("auto_response_enabled", "auto_response_dry_run"),
                ("risk_alert_score", "risk_lock_score"),
                ("risk_country_count", "risk_country_hours"),
                "risk_sweep_days",
                ("auto_lock_limit", "auto_lock_window_minutes"),
                ("auto_response_tripped", "auto_response_tripped_at"),
                ("unverified_expiry_enabled", "unverified_expiry_hours"),
            ),
            "description": "Dry-run records and notifies what would happen and changes no account. Protected "
            "accounts (staff, whitelisted users, NAI_SECURITY_PROTECTED_ACCOUNT_CHECK) are only ever alerted on. "
            "The circuit breaker stops auto-locks and expiries after too many; reset it with the 'Reset "
            "auto-response circuit breaker' action. "
            "Every action is listed, and can be reverted, under Automated Actions.",
        },
    ),
)
