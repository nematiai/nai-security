from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models


class SecuritySettingsAgentic(models.Model):
    """Settings added in 4.0.0: attack agents. Detection and its instant block start on."""

    agentic_detection_enabled = models.BooleanField(
        default=True,
        help_text="Refuse requests carrying an attack agent's marks: ARTEX, HexStrike or CyberStrikeAI user "
        "agents, their probe strings and headers, unsigned alg:none tokens",
    )
    agentic_auto_block = models.BooleanField(
        default=True,
        help_text="Also block the sender's IP at once, and an IP that read the site with an AI coding assistant "
        "and then sent a request nai-security refuses. A request another site's page triggered never blocks",
    )
    rotating_probe_ips = models.PositiveIntegerField(
        default=0,
        help_text="Alert when this many different IPs probe login, admin, account, checkout or upload paths "
        "within the window, a few requests each (rotating proxies). 0 = off",
    )
    rotating_probe_window_minutes = models.PositiveIntegerField(
        default=40, validators=[MinValueValidator(1), MaxValueValidator(1440)]
    )

    class Meta:
        abstract = True
