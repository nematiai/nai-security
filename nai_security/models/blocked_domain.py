from django.db import models


class BlockedDomain(models.Model):
    """
    Blocked email domains (e.g., disposable email services).
    Blocks all emails from these domains during registration.
    """

    DOMAIN_TYPE_CHOICES = [
        ('disposable', 'Disposable Email'),
        ('spam', 'Known Spam Domain'),
        ('competitor', 'Competitor Domain'),
        ('custom', 'Custom Block'),
    ]

    domain = models.CharField(
        max_length=255, unique=True, db_index=True, help_text="Domain to block (e.g., tempmail.com)"
    )
    domain_type = models.CharField(max_length=20, choices=DOMAIN_TYPE_CHOICES, default='disposable')
    reason = models.TextField(blank=True, help_text="Reason for blocking")
    is_active = models.BooleanField(default=True, db_index=True)
    is_auto_synced = models.BooleanField(default=False, help_text="Automatically synced from public list")
    include_subdomains = models.BooleanField(
        default=False, help_text="Also block every subdomain (mail.evil.io, x1.evil.io). Off = this exact domain only"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "security_blocked_domain"
        verbose_name = "Blocked Domain"
        verbose_name_plural = "Blocked Domains"
        ordering = ['domain']
        indexes = [
            models.Index(fields=['domain', 'is_active']),
        ]

    def save(self, *args, **kwargs):
        if self.domain:
            self.domain = self.domain.strip().lower()
        super().save(*args, **kwargs)

    def __str__(self):
        auto = " [SYNCED]" if self.is_auto_synced else ""
        return f"{self.domain}{auto}"

    @classmethod
    def blocking(cls, domain: str):
        """Active rows that block domain: its own row, or a parent's (never the bare TLD) with include_subdomains."""
        labels = domain.split('.')
        query = models.Q(domain__iexact=domain)
        for i in range(1, len(labels) - 1):
            query |= models.Q(domain__iexact='.'.join(labels[i:]), include_subdomains=True)
        return cls.objects.filter(query, is_active=True)

    @classmethod
    def is_domain_blocked(cls, email: str) -> bool:
        """Check if email domain is blocked: listed here, or (each behind its own toggle) a reserved
        name or a domain with no mail server."""
        from ..signup.domains import has_mail_server, is_reserved_domain
        from ..signup.velocity import email_domain
        from .security_settings import SecuritySettings

        domain = email_domain(email)
        if not domain:
            return False
        settings = SecuritySettings.get_settings()
        if settings.reject_reserved_domains and is_reserved_domain(domain):
            return True
        if settings.mx_check_enabled and not has_mail_server(domain):
            return True
        if not settings.domain_blocking_enabled:
            return False
        return cls.blocking(domain).exists()
