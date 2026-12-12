"""A stand-in Cloudflare Access team: signs tokens and serves its public keys."""

import functools
import time
from unittest import mock

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from tests._v240 import FakeResponse

TEAM = 'example.cloudflareaccess.com'
AUD = 'a' * 64
VISITOR = '203.0.113.5'


@functools.cache
def private_key(kid='k1'):
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def jwks(*kids):
    algorithm = jwt.algorithms.RSAAlgorithm
    return {
        'keys': [
            {**algorithm.to_jwk(private_key(kid).public_key(), as_dict=True), 'kid': kid, 'alg': 'RS256', 'use': 'sig'}
            for kid in kids
        ]
    }


def token(kid='k1', signer=None, **claims):
    now = int(time.time())
    payload = {'aud': [AUD], 'iss': f'https://{TEAM}', 'iat': now, 'nbf': now, 'exp': now + 600, 'email': 'a@ex.com'}
    payload = {k: v for k, v in {**payload, **claims}.items() if v is not None}
    return jwt.encode(payload, private_key(signer or kid), algorithm='RS256', headers={'kid': kid})


def serves(*kids, **kwargs):
    """Patch the certs request: a list of key ids, or any mock.patch argument."""
    return mock.patch('nai_security.access.requests.get', **(kwargs or {'return_value': FakeResponse(jwks(*kids))}))
