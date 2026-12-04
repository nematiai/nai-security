from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("nai_security", "0009_signature_and_passive_scan"),
    ]

    operations = [
        migrations.AlterField(
            model_name="whitelisteduser",
            name="exemption_type",
            field=models.CharField(
                choices=[
                    ("rate_limit", "Rate Limiting Only"),
                    ("ip_block", "IP Blocking Only"),
                    ("geo_block", "Country/Geo Blocking Only"),
                    ("lockout", "Login Lockout Only"),
                    ("all", "All Security Checks"),
                ],
                default="all",
                help_text="Type of security check to bypass",
                max_length=20,
            ),
        ),
    ]
