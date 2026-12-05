"""Signers for SecurityLogSeal checkpoints: ML-DSA-65 (FIPS 204, the [pq] extra) or HMAC-SHA256."""

import base64
import binascii
import hashlib
import hmac

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

CONTEXT = b"nai-security-log-seal"


class HmacSigner:
    algorithm = "hmac-sha256"

    def __init__(self, key: str):
        if len(key) < 32:
            raise ImproperlyConfigured("NAI_SECURITY_LOG_SIGNING_KEY needs at least 32 characters")
        self._key = key.encode()

    def sign(self, message: bytes) -> str:
        return base64.b64encode(hmac.new(self._key, CONTEXT + message, hashlib.sha256).digest()).decode()

    def verify(self, signature: str, message: bytes) -> bool:
        return hmac.compare_digest(self.sign(message), signature)


class MldsaSigner:
    algorithm = "ml-dsa-65"

    def __init__(self, seed_hex: str = "", public_key_hex: str = ""):
        try:
            from cryptography.exceptions import UnsupportedAlgorithm
            from cryptography.hazmat.primitives.asymmetric import mldsa
        except ImportError as e:
            raise ImproperlyConfigured("ML-DSA log seals need the pq extra: pip install 'nai-security[pq]'") from e
        try:
            self._private = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(seed_hex)) if seed_hex else None
            self._public = (
                self._private.public_key()
                if self._private
                else mldsa.MLDSA65PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
            )
        except UnsupportedAlgorithm as e:
            raise ImproperlyConfigured("This cryptography build has no ML-DSA: it needs OpenSSL 3.5 or newer") from e
        except ValueError as e:
            raise ImproperlyConfigured("The ML-DSA seed must be 64 hex characters and the public key 3904") from e

    def public_key_hex(self) -> str:
        return self._public.public_bytes_raw().hex()

    def sign(self, message: bytes) -> str:
        if self._private is None:
            raise ImproperlyConfigured("A public key verifies seals but cannot sign them")
        return base64.b64encode(self._private.sign(message, CONTEXT)).decode()

    def verify(self, signature: str, message: bytes) -> bool:
        from cryptography.exceptions import InvalidSignature

        try:
            self._public.verify(base64.b64decode(signature, validate=True), message, CONTEXT)
        except (InvalidSignature, binascii.Error, ValueError):
            return False
        return True


def get_signer():
    if seed := getattr(settings, "NAI_SECURITY_LOG_MLDSA_SEED", ""):
        return MldsaSigner(seed_hex=seed)
    if key := getattr(settings, "NAI_SECURITY_LOG_SIGNING_KEY", ""):
        return HmacSigner(key)
    raise ImproperlyConfigured(
        "Set NAI_SECURITY_LOG_MLDSA_SEED (ML-DSA-65, needs the pq extra) or NAI_SECURITY_LOG_SIGNING_KEY "
        "(HMAC-SHA256) to seal the security log"
    )


def get_verifiers(public_key_hex: str = "") -> dict:
    if public_key_hex:  # an auditor pinning the public key must not accept seals an HMAC key could forge
        return {MldsaSigner.algorithm: MldsaSigner(public_key_hex=public_key_hex)}
    verifiers: dict = {}
    if key := getattr(settings, "NAI_SECURITY_LOG_SIGNING_KEY", ""):
        verifiers[HmacSigner.algorithm] = HmacSigner(key)
    if seed := getattr(settings, "NAI_SECURITY_LOG_MLDSA_SEED", ""):
        verifiers[MldsaSigner.algorithm] = MldsaSigner(seed_hex=seed)
    return verifiers
