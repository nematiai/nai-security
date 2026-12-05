from django.core.exceptions import ImproperlyConfigured
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "Check every security log seal: its signature, its place in the chain and the rows it covers"

    def add_arguments(self, parser):
        parser.add_argument("--public-key", default="", help="Hex ML-DSA-65 public key to verify with")
        parser.add_argument("--retention-days", type=int, default=0, help="Seals older than this may have no rows left")
        parser.add_argument("--expect-head", default="", help="Latest SECURITY_LOG_SEALED digest, from off-host logs")

    def handle(self, *args, **options):
        from nai_security.log_seal import verify
        from nai_security.log_signing import get_verifiers

        try:
            verifiers = get_verifiers(options["public_key"])
        except ImproperlyConfigured as e:
            raise CommandError(e) from e
        seals, problems = verify(verifiers, options["retention_days"], options["expect_head"])
        for problem in problems:
            self.stderr.write(problem)
        if problems:
            raise CommandError(f"{len(problems)} problem(s) in {seals} seal(s)")
        self.stdout.write(self.style.SUCCESS(f"{seals} seal(s) verified"))
