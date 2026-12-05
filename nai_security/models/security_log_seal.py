from django.db import models


class SecurityLogSeal(models.Model):
    """A signed checkpoint over SecurityLog rows first_id..last_id, chained to the seal before it."""

    first_id = models.BigIntegerField(unique=True)
    last_id = models.BigIntegerField()
    row_count = models.PositiveIntegerField()
    previous_digest = models.CharField(max_length=64)
    digest = models.CharField(max_length=64)
    algorithm = models.CharField(max_length=20)
    signature = models.TextField()
    created_at = models.DateTimeField(db_index=True)

    class Meta:
        db_table = "security_security_log_seal"
        verbose_name = "Security Log Seal"
        verbose_name_plural = "Security Log Seals"
        ordering = ['-first_id']

    def __str__(self):
        return f"Rows {self.first_id}-{self.last_id} ({self.algorithm})"
