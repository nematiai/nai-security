from django.core.exceptions import ImproperlyConfigured
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "Sign new security log rows into the tamper-evident seal chain"

    def add_arguments(self, parser):
        parser.add_argument("--public-key", action="store_true", help="Print the ML-DSA-65 public key and exit")

    def handle(self, *args, **options):
        from nai_security.log_seal import SealChainRolledBack, seal_pending
        from nai_security.log_signing import get_signer

        try:
            signer = get_signer()
        except ImproperlyConfigured as e:
            raise CommandError(e) from e
        if options["public_key"]:
            if not hasattr(signer, "public_key_hex"):
                raise CommandError("HMAC-SHA256 seals have no public key; set NAI_SECURITY_LOG_MLDSA_SEED")
            self.stdout.write(signer.public_key_hex())
            return
        try:
            sealed = seal_pending(signer)
        except SealChainRolledBack as e:
            raise CommandError(f"{e}. Seals were deleted; run verify_security_log before sealing again") from e
        self.stdout.write(f"Sealed {sealed} new batch(es) with {signer.algorithm}")
