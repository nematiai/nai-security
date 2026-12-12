from django.core.management.base import BaseCommand

from nai_security.origin import HEADER, origin_secret


class Command(BaseCommand):
    help = "Print the header a Cloudflare Transform Rule must set before cloudflare_only is turned on. It is a secret."

    def handle(self, *args, **options):
        self.stdout.write("Cloudflare > your domain > Rules > Create rule > Request Header Transform Rule > Set static")
        self.stdout.write(f"Header name: {HEADER}")
        self.stdout.write(f"Value:       {origin_secret()}")
        self.stdout.write("Apply it to all incoming requests. It changes when SECRET_KEY does.")
