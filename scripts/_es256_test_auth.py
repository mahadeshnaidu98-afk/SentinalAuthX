"""
Ephemeral ES256 (EC P-256) JWT test issuer & JWKS fixture for live acceptance scripts.
Exercises the production asymmetric ES256 verification path in app.auth without
relying on legacy HS256 secrets or triggering InsecureKeyLengthWarning.
"""

import json
import time
from cryptography.hazmat.primitives.asymmetric import ec
import jwt
from jwt import PyJWKSet
from jwt.algorithms import ECAlgorithm
import app.auth as auth_mod

_PRIVATE_KEY = ec.generate_private_key(ec.SECP256R1())
_PUBLIC_KEY = _PRIVATE_KEY.public_key()
_KID = "sentinelauth-live-acceptance-ec-p256"

_JWK_DICT = json.loads(ECAlgorithm.to_jwk(_PUBLIC_KEY))
_JWK_DICT["kid"] = _KID
_JWK_DICT["use"] = "sig"
_JWK_DICT["alg"] = "ES256"
_JWK_SET = PyJWKSet.from_dict({"keys": [_JWK_DICT]})


class _TestJWKSClient:
    def get_signing_key_from_jwt(self, token: str):
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        return _JWK_SET[kid]


_TEST_JWKS_CLIENT = _TestJWKSClient()
auth_mod.get_jwks_client = lambda *args, **kwargs: _TEST_JWKS_CLIENT


def create_es256_test_token(
    user_id: str,
    email: str,
    org_id: str,
    exp_delta: int = 3600,
) -> str:
    now = int(time.time())
    issuer = auth_mod.os.getenv(
        "SUPABASE_JWT_ISSUER",
        "https://hoptfiesjrpujeizmwdw.supabase.co/auth/v1",
    )
    payload = {
        "sub": user_id,
        "email": email,
        "organization_id": org_id,
        "role": "authenticated",
        "aud": "authenticated",
        "iss": issuer,
        "iat": now - 5,
        "exp": now + exp_delta,
    }
    return jwt.encode(
        payload,
        _PRIVATE_KEY,
        algorithm="ES256",
        headers={"kid": _KID, "typ": "JWT", "alg": "ES256"},
    )
