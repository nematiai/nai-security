from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import models
from django.utils import timezone


class AutomatedAction(models.Model):
    """One automated decision about an account. Nothing here deletes data: a lock or an expiry sets
    is_active=False, and a person can revert it from the admin."""

    ACTION_CHOICES = [('alert', 'Alert'), ('lock', 'Lock'), ('expire', 'Expire unverified')]
    SOURCE_CHOICES = [
        ('signup', 'Signup'),
        ('login', 'Login'),
        ('sweep', 'Sweep'),
        ('expiry', 'Expiry'),
        ('api', 'API'),
    ]
    DEACTIVATING = ('lock', 'expire')

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name='+', db_index=False
    )
    action = models.CharField(max_length=10, choices=ACTION_CHOICES)
    score = models.PositiveIntegerField(default=0)
    reasons = models.JSONField(default=list, blank=True)
    source = models.CharField(max_length=10, choices=SOURCE_CHOICES, default='api')
    dry_run = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    reverted_at = models.DateTimeField(null=True, blank=True)
    reverted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+'
    )

    class Meta:
        db_table = "security_automated_action"
        verbose_name = "Automated Action"
        verbose_name_plural = "Automated Actions"
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['user', '-created_at']),
            models.Index(fields=['action', 'dry_run', '-created_at']),
        ]

    def __str__(self):
        mode = " (dry-run)" if self.dry_run else ""
        return f"{self.get_action_display()}{mode} user #{self.user_id} score {self.score}"

    @property
    def revertible(self) -> bool:
        return self.action in self.DEACTIVATING and not self.dry_run and not self.reverted_at and bool(self.user_id)

    def revert(self, by) -> bool:
        """Re-activate the account and record who did it. False if there is nothing to revert."""
        if not self.revertible:
            return False
        get_user_model().objects.filter(pk=self.user_id).update(is_active=True)
        self.reverted_at, self.reverted_by = timezone.now(), by
        self.save(update_fields=['reverted_at', 'reverted_by'])
        return True
