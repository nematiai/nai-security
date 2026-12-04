from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("nai_security", "0008_securitysettings_log_retention_days"),
    ]

    operations = [
        migrations.AddField(
            model_name="securitysettings",
            name="signature_detection_enabled",
            field=models.BooleanField(
                default=True,
                help_text="Match requests against the injection signature set (SQLi, NoSQL, SSTI, ...)",
            ),
        ),
        migrations.AddField(
            model_name="securitysettings",
            name="signature_blocking_enabled",
            field=models.BooleanField(
                default=False,
                help_text="Return 403 on a signature match. Off = log only, which is the safe default until you have seen what your own traffic matches",
            ),
        ),
        migrations.AddField(
            model_name="securitysettings",
            name="passive_scan_enabled",
            field=models.BooleanField(
                default=True,
                help_text="Inspect our own responses for internal IPs, database errors, stack traces and missing security headers (requires PassiveScanMiddleware)",
            ),
        ),
        migrations.AlterField(
            model_name="securitylog",
            name="action",
            field=models.CharField(
                choices=[
                    ("COUNTRY_BLOCK", "Blocked by Country"),
                    ("COUNTRY_WHITELIST_BLOCK", "Blocked - Country Not in Whitelist"),
                    ("IP_BLOCK", "Blocked by IP"),
                    ("EMAIL_BLOCK", "Blocked by Email"),
                    ("DOMAIN_BLOCK", "Blocked by Domain"),
                    ("USER_AGENT_BLOCK", "Blocked by User Agent"),
                    ("PATH_BLOCK", "Blocked by Path"),
                    ("RATE_LIMIT", "Rate Limited"),
                    ("AXES_LOCK", "Login Locked (Axes)"),
                    ("SUSPICIOUS_LOGIN", "Suspicious Login Detected"),
                    ("AUTO_BLOCK_IP", "IP Auto-Blocked"),
                    ("AUTO_BLOCK_COUNTRY", "Country Auto-Blocked"),
                    ("SIGNATURE_MATCH", "Injection Signature Matched"),
                    ("PASSIVE_ALERT", "Leak Found in Our Response"),
                ],
                db_index=True,
                max_length=30,
            ),
        ),
    ]
