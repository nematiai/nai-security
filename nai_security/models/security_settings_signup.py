from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models

MAJOR_PROVIDERS = (
    'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'yahoo.com', 'ymail.com',
    'icloud.com', 'me.com', 'mac.com', 'aol.com', 'proton.me', 'protonmail.com', 'pm.me', 'gmx.com', 'gmx.de',
    'gmx.net', 'web.de', 'mail.com', 'zoho.com', 'yandex.com', 'yandex.ru', 'mail.ru', 'qq.com', '163.com',
    '126.com', 'naver.com',
)  # fmt: skip


class SecuritySettingsSignup(models.Model):
    """Signup protection. Everything starts off, so an upgrade changes no traffic."""

    VELOCITY_ACTIONS = [('require_captcha', 'Require a CAPTCHA'), ('block', 'Block the signup')]
    CAPTCHA_MODES = [('on_velocity', 'Only when a velocity limit trips'), ('always', 'Every signup')]

    signup_velocity_enabled = models.BooleanField(
        default=False,
        help_text="Limit signups across all IPs, globally and per email domain. Your signup code calls "
        "nai_security.signup.check_signup_velocity and record_signup_attempt",
    )
    signup_global_limit = models.PositiveIntegerField(
        default=30, help_text="Signups (attempted or successful) allowed per window across all IPs. 0 = off"
    )
    signup_global_window_minutes = models.PositiveIntegerField(
        default=10, validators=[MinValueValidator(1), MaxValueValidator(1440)]
    )
    signup_domain_limit = models.PositiveIntegerField(
        default=5, help_text="Signups allowed per email domain per window; allowlisted providers are exempt. 0 = off"
    )
    signup_domain_window_minutes = models.PositiveIntegerField(
        default=60, validators=[MinValueValidator(1), MaxValueValidator(10080)]
    )
    signup_domain_allowlist = models.TextField(
        default="\n".join(MAJOR_PROVIDERS),
        blank=True,
        help_text="One domain per line: large providers whose users share a domain. Never domain-limited or "
        "auto-blocked; still counted toward the global limit",
    )
    signup_velocity_action = models.CharField(
        max_length=20, choices=VELOCITY_ACTIONS, default='require_captcha', help_text="What a tripped limit returns"
    )
    signup_auto_block_domain = models.BooleanField(
        default=False,
        help_text="When one domain trips its limit, add it to Blocked Domains as spam. Never an allowlisted provider",
    )
    signup_auto_block_min_ips = models.PositiveIntegerField(
        default=3,
        validators=[MinValueValidator(1)],
        help_text="Auto-block a domain only once this many different IPs signed up with it in the window, so one "
        "busy school or office behind a single address is never blocked as spam",
    )

    captcha_enabled = models.BooleanField(
        default=False,
        help_text="Verify CAPTCHA tokens server-side (nai_security.signup.verify_captcha). The secret comes from "
        "NAI_SECURITY_TURNSTILE_SECRET_KEY in Django settings, never the database",
    )
    captcha_mode = models.CharField(
        max_length=20, choices=CAPTCHA_MODES, default='on_velocity', help_text="When captcha_required() says yes"
    )
    captcha_fail_open = models.BooleanField(
        default=False, help_text="Let signups through while the CAPTCHA provider is unreachable. Off = fail closed"
    )
    altcha_cost = models.PositiveIntegerField(
        default=5000,
        validators=[MinValueValidator(1)],
        help_text="ALTCHA only: PBKDF2 rounds the visitor's browser runs per puzzle. Higher costs bots more and "
        "makes people wait longer",
    )
    altcha_expire_minutes = models.PositiveIntegerField(
        default=10, validators=[MinValueValidator(1)], help_text="ALTCHA only: how long a puzzle can be solved and sent"
    )
    reject_reserved_domains = models.BooleanField(
        default=False,
        help_text="Refuse addresses at names reserved by RFC 2606/6761, which cannot receive mail: "
        "example.com/.net/.org and anything under .test, .example, .invalid, .localhost",
    )
    mx_check_enabled = models.BooleanField(
        default=False,
        help_text="Refuse domains with no mail server: no MX and no address record, or a Null MX (RFC 7505). "
        "Needs nai-security[dns]; a DNS timeout lets the address through",
    )

    class Meta:
        abstract = True
