"""Deploy check: JWTs signed with RSA, ECDSA or EdDSA, which NIST IR 8547 deprecates
after 2030 and disallows after 2035. HMAC (HS256/HS384/HS512) is not affected."""

from django.apps import apps
from django.conf import settings
from django.core.checks import Info, Tags, Warning, register

DEADLINE = "NIST IR 8547 deprecates RSA, ECDSA and EdDSA signatures after 2030 and disallows them after 2035"


def _quantum_vulnerable(algorithm) -> bool:
    return str(algorithm).upper().startswith(("RS", "PS", "ES", "ED"))


def _signing_algorithms():
    for name in ("SIMPLE_JWT", "NINJA_JWT"):
        yield f"{name}['ALGORITHM']", (getattr(settings, name, None) or {}).get("ALGORITHM", "HS256")
    if "jwt" in str(getattr(settings, "HEADLESS_TOKEN_STRATEGY", "")).lower():
        yield "HEADLESS_JWT_ALGORITHM", getattr(settings, "HEADLESS_JWT_ALGORITHM", "RS256")


def _fixed_rsa_signers():
    if apps.is_installed("allauth.idp.oidc"):
        yield "allauth.idp.oidc signs ID tokens with RS256"
    if (getattr(settings, "OAUTH2_PROVIDER", None) or {}).get("OIDC_RSA_PRIVATE_KEY"):
        yield "django-oauth-toolkit signs RS256 ID tokens with OAUTH2_PROVIDER['OIDC_RSA_PRIVATE_KEY']"


@register(Tags.security, deploy=True)
def check_quantum_vulnerable_jwt(app_configs, **kwargs):
    found = [
        Warning(
            f"JWTs are signed with a quantum-vulnerable algorithm: {setting} = {algorithm!r}. {DEADLINE}.",
            hint="If only your own services verify these tokens, switch to HS256 or HS512. If a third "
            "party verifies them, no post-quantum JWT algorithm is in PyJWT yet (ML-DSA, RFC 9964): list "
            "nai_security.W011 in SILENCED_SYSTEM_CHECKS until it is.",
            id="nai_security.W011",
        )
        for setting, algorithm in _signing_algorithms()
        if _quantum_vulnerable(algorithm)
    ]
    found += [
        Info(
            f"{signer}, a quantum-vulnerable algorithm. {DEADLINE}.",
            hint="Nothing to change yet: neither library offers a post-quantum algorithm. Revisit when "
            "PyJWT ships ML-DSA (RFC 9964).",
            id="nai_security.I011",
        )
        for signer in _fixed_rsa_signers()
    ]
    return found
