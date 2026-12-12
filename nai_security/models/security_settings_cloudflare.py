from django.core.exceptions import ValidationError
from django.db import models


class SecuritySettingsCloudflare(models.Model):
    """Settings added in 4.1.0: pages only the team may open, and an origin only Cloudflare may reach. All start empty."""

    private_paths = models.TextField(
        blank=True,
        help_text="Paths only people signed in through Cloudflare Access may open, one per line: your admin, API docs "
        "and schema. Covers everything below each; * matches anything. Needs the two fields below",
    )
    access_team_domain = models.CharField(
        max_length=255, blank=True, help_text="Your Cloudflare Access team domain, ending in .cloudflareaccess.com"
    )
    access_audiences = models.TextField(
        blank=True,
        help_text="Application Audience (AUD) tags, one per line: Zero Trust > Access controls > Applications > "
        "Additional settings",
    )
    cloudflare_only = models.BooleanField(
        default=False,
        help_text="Refuse requests that skip Cloudflare. First add the header that manage.py cloudflare_secret prints "
        "to your zone as a request header Transform Rule, or every visitor is refused",
    )

    class Meta:
        abstract = True

    def clean(self):
        super().clean()
        from ..access import TEAM, lines

        errors = {}
        paths = lines(self.private_paths)
        if any(not path.startswith('/') for path in paths):
            errors['private_paths'] = "Every line must start with /."
        if self.access_team_domain and not TEAM.fullmatch(self.access_team_domain):
            errors['access_team_domain'] = "Use the team domain alone, ending in .cloudflareaccess.com, no https://."
        if paths and not self.access_team_domain:
            errors.setdefault('access_team_domain', "Private paths need the team domain.")
        if paths and not lines(self.access_audiences):
            errors['access_audiences'] = "Private paths need at least one AUD tag."
        if errors:
            raise ValidationError(errors)
