import django.core.validators
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("nai_security", "0010_whitelisteduser_lockout_exemption"),
    ]

    operations = [
        migrations.AddField(
            model_name="securitysettings",
            name="auto_block_path_probe",
            field=models.BooleanField(
                default=False,
                help_text="Block an IP on its first request to a leak path (/.env, /.git, *.php, ...), for the "
                "auto-block duration. Needs path blocking. Off by default: one probe blocks everyone behind a shared IP",
            ),
        ),
        migrations.AddField(
            model_name="securitysettings",
            name="auto_block_spray_usernames",
            field=models.PositiveIntegerField(
                default=0,
                help_text="Block an IP that fails logins for this many different usernames within the spray window. "
                "0 = off. Counted in the Django cache: use a shared cache (Redis) when running several workers",
            ),
        ),
        migrations.AddField(
            model_name="securitysettings",
            name="auto_block_spray_window_minutes",
            field=models.PositiveIntegerField(
                default=10,
                help_text="Time window (minutes) for the username spray count",
                validators=[
                    django.core.validators.MinValueValidator(1),
                    django.core.validators.MaxValueValidator(1440),
                ],
            ),
        ),
    ]
