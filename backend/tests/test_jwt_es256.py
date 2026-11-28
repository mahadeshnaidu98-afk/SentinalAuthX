"""
SentinelAuth X - Asymmetric ES256 & Dual Cryptographic JWT Verification Tests

Tests:
1. Valid ES256 token verification using controlled EC P-256 test key & JWKS fixture.
2. Forged signature rejection (signed with unauthorized EC key).
3. Tampered payload rejection.
4. Expired token rejection.
5. Wrong audience ('aud') rejection.
6. Wrong issuer ('iss') rejection.
7. Unknown Key ID ('kid') and missing 'kid' rejection.
8. Unsupported algorithm rejection ('none', 'RS256', etc.).
9. Algorithm confusion defense: ES256 cannot be validated with HMAC secret.
10. Existing HS256 compatibility where explicitly configured.
11. Missing cryptography library handling (fail-closed).
12. JWKS retrieval / network failure handling (fail-closed).
13. Full API integration test with FastAPI TestClient on /api/v1/risk/evaluate and /api/v1/telemetry/login.
"""

import sys
import base64
import json
import time
from pathlib import Path
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
import jwt
from jwt import PyJWKSet
from jwt.algorithms import ECAlgorithm
from jwt.exceptions import PyJWKClientError
from fastapi.testclient import TestClient

# Ensure backend directory is in sys.path
backend_dir = Path(__file__).resolve().parent.parent
if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))

import app.auth as auth_mod
from app.auth import (
    verify_supabase_jwt,
    get_authenticated_actor,
    AuthenticationError,
    ConfigurationError,
    get_allowed_algorithms,
    get_jwt_verification_secret,
    DEFAULT_DEV_JWT_SECRET,
)
from app.main import app

client = TestClient(app)


@pytest.fixture(scope="module")
def ec_key_pair():
    """Generates an ephemeral EC P-256 key pair and corresponding JWK Set fixture."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()

    jwk_dict = json.loads(ECAlgorithm.to_jwk(public_key))
    jwk_dict["kid"] = "sentinel-auth-test-ec-kid-1"
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "ES256"

    jwk_set = PyJWKSet.from_dict({"keys": [jwk_dict]})
    return {
        "private_key": private_key,
        "public_key": public_key,
        "kid": "sentinel-auth-test-ec-kid-1",
        "jwk_set": jwk_set,
    }


@pytest.fixture(scope="module")
def rogue_ec_key_pair():
    """Generates an unauthorized rogue EC key pair with the same kid to simulate forgery."""
    rogue_private = ec.generate_private_key(ec.SECP256R1())
    return {
        "private_key": rogue_private,
        "kid": "sentinel-auth-test-ec-kid-1",
    }


def create_es256_token(
    private_key,
    kid="sentinel-auth-test-ec-kid-1",
    sub="usr_test_es256_001",
    email="analyst@sentinelauth.io",
    role="authenticated",
    aud="authenticated",
    iss="https://hoptfiesjrpujeizmwdw.supabase.co/auth/v1",
    exp_offset_seconds=3600,
    extra_claims=None,
    headers=None,
):
    """Helper to generate signed ES256 test tokens."""
    now = int(time.time())
    payload = {
        "sub": sub,
        "email": email,
        "role": role,
        "aud": aud,
        "iss": iss,
        "iat": now,
        "exp": now + exp_offset_seconds,
    }
    if extra_claims:
        payload.update(extra_claims)

    jwt_headers = {"kid": kid, "typ": "JWT", "alg": "ES256"}
    if headers:
        jwt_headers.update(headers)

    return jwt.encode(payload, private_key, algorithm="ES256", headers=jwt_headers)


# ---------------------------------------------------------------------------
# 1. Valid ES256 Token Verification
# ---------------------------------------------------------------------------

def test_es256_valid_token_verification(ec_key_pair):
    """Verifies that an authentic ES256 token signed with matching JWKS key validates correctly."""
    token = create_es256_token(ec_key_pair["private_key"], kid=ec_key_pair["kid"])
    claims = verify_supabase_jwt(token, jwks_client=ec_key_pair["jwk_set"])

    assert claims["sub"] == "usr_test_es256_001"
    assert claims["email"] == "analyst@sentinelauth.io"
    assert claims["role"] == "authenticated"
    assert claims["aud"] == "authenticated"


def test_get_authenticated_actor_with_valid_es256(ec_key_pair):
    """Verifies that get_authenticated_actor parses actor identity from a valid ES256 token."""
    token = create_es256_token(ec_key_pair["private_key"], kid=ec_key_pair["kid"])
    actor = get_authenticated_actor(f"Bearer {token}", jwks_client=ec_key_pair["jwk_set"])

    assert actor is not None
    assert actor["id"] == "usr_test_es256_001"
    assert actor["email"] == "analyst@sentinelauth.io"
    assert actor["role"] == "authenticated"


# ---------------------------------------------------------------------------
# 2. Forged & Invalid Signature Rejection
# ---------------------------------------------------------------------------

def test_es256_forged_signature_rejection(ec_key_pair, rogue_ec_key_pair):
    """Verifies that tokens signed with a rogue key using the same kid are rejected."""
    forged_token = create_es256_token(
        rogue_ec_key_pair["private_key"],
        kid=ec_key_pair["kid"],
        sub="attacker_impersonating_admin",
    )

    with pytest.raises(AuthenticationError) as exc_info:
        verify_supabase_jwt(forged_token, jwks_client=ec_key_pair["jwk_set"])

    assert exc_info.value.error_code == "invalid_signature"
    assert "signature verification failed" in str(exc_info.value).lower()


def test_es256_tampered_payload_rejection(ec_key_pair):
    """Verifies that tampering with token payload after signing invalidates the signature."""
    token = create_es256_token(ec_key_pair["private_key"], kid=ec_key_pair["kid"])
    parts = token.split(".")
    # Tamper with payload by changing base64 string
    tampered_payload = base64.urlsafe_b64encode(b'{"sub":"attacker","aud":"authenticated","exp":9999999999}').decode().rstrip("=")
    tampered_token = f"{parts[0]}.{tampered_payload}.{parts[2]}"

    with pytest.raises(AuthenticationError) as exc_info:
        verify_supabase_jwt(tampered_token, jwks_client=ec_key_pair["jwk_set"])

    assert exc_info.value.error_code in ("invalid_signature", "invalid_token")


# ---------------------------------------------------------------------------
# 3. Claims Verification: Expired, Wrong Audience, Wrong Issuer
# ---------------------------------------------------------------------------

def test_es256_expired_token_rejection(ec_key_pair):
    """Verifies that expired ES256 tokens are rejected with token_expired code."""
    expired_token = create_es256_token(
        ec_key_pair["private_key"],
        kid=ec_key_pair["kid"],
        exp_offset_seconds=-300,  # 5 minutes in the past
    )

    with pytest.raises(AuthenticationError) as exc_info:
        verify_supabase_jwt(expired_token, jwks_client=ec_key_pair["jwk_set"])

    assert exc_info.value.error_code == "token_expired"
    assert "expired" in str(exc_info.value).lower()


def test_es256_wrong_audience_rejection(ec_key_pair):
    """Verifies that tokens with incorrect audience are rejected."""
    wrong_aud_token = create_es256_token(
        ec_key_pair["private_key"],
        kid=ec_key_pair["kid"],
        aud="unauthorized_service",
    )

    with pytest.raises(AuthenticationError) as exc_info:
        verify_supabase_jwt(wrong_aud_token, audience="authenticated", jwks_client=ec_key_pair["jwk_set"])

    assert exc_info.value.error_code == "invalid_audience"


def test_es256_wrong_issuer_rejection(ec_key_pair):
    """Verifies that tokens with incorrect issuer are rejected when issuer is enforced."""
    token = create_es256_token(
        ec_key_pair["private_key"],
        kid=ec_key_pair["kid"],
        iss="https://rogue-tenant.supabase.co/auth/v1",
    )

    with pytest.raises(AuthenticationError) as exc_info:
        verify_supabase_jwt(
            token,
            issuer="https://legitimate-tenant.supabase.co/auth/v1",
            jwks_client=ec_key_pair["jwk_set"],
        )

    assert exc_info.value.error_code == "invalid_issuer"


# ---------------------------------------------------------------------------
# 4. Key ID (kid) & Algorithm Enforcement
# ---------------------------------------------------------------------------

def test_es256_unknown_kid_rejection(ec_key_pair):
    """Verifies that tokens referencing an unknown kid in the JWKS are rejected."""
    unknown_kid_token = create_es256_token(
        ec_key_pair["private_key"],
        kid="unknown-nonexistent-key-id",
    )

    with pytest.raises(AuthenticationError) as exc_info:
        verify_supabase_jwt(unknown_kid_token, jwks_client=ec_key_pair["jwk_set"])

    assert exc_info.value.error_code == "invalid_key_id"


def test_es256_missing_kid_rejection(ec_key_pair):
    """Verifies that ES256 tokens missing 'kid' in header are rejected."""
    now = int(time.time())
    payload = {"sub": "usr_no_kid", "aud": "authenticated", "exp": now + 3600}
    token = jwt.encode(payload, ec_key_pair["private_key"], algorithm="ES256", headers={"typ": "JWT"})

    with pytest.raises(AuthenticationError) as exc_info:
        verify_supabase_jwt(token, jwks_client=ec_key_pair["jwk_set"])

    assert exc_info.value.error_code in ("missing_kid", "invalid_key_id")


def test_unsupported_algorithm_none_rejection():
    """Verifies that 'none' algorithm is strictly rejected by server-side policy."""
    now = int(time.time())
    payload = {"sub": "attacker", "aud": "authenticated", "exp": now + 3600}
    header_b64 = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
    payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    token = f"{header_b64}.{payload_b64}."

    with pytest.raises(AuthenticationError) as exc_info:
        verify_supabase_jwt(token)

    assert exc_info.value.error_code == "unsupported_algorithm"
    assert "not permitted" in str(exc_info.value).lower()


def test_unsupported_algorithm_rs256_rejected():
    """Verifies that an algorithm outside allowed list (e.g. RS256) is rejected."""
    header_b64 = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT","kid":"k1"}').decode().rstrip("=")
    payload_b64 = base64.urlsafe_b64encode(b'{"sub":"usr1","aud":"authenticated","exp":9999999999}').decode().rstrip("=")
    token = f"{header_b64}.{payload_b64}.dummy_sig"

    with pytest.raises(AuthenticationError) as exc_info:
        verify_supabase_jwt(token, algorithms=["ES256", "HS256"])

    assert exc_info.value.error_code == "unsupported_algorithm"


# ---------------------------------------------------------------------------
# 5. Algorithm Confusion Defense: ES256 vs HS256 Isolation
# ---------------------------------------------------------------------------

def test_es256_never_uses_hmac_secret(ec_key_pair, monkeypatch):
    """
    Verifies that ES256 verification path strictly uses EC public key from JWKS
    and refuses to use HMAC secret.
    """
    token = create_es256_token(ec_key_pair["private_key"], kid=ec_key_pair["kid"])

    claims = verify_supabase_jwt(
        token,
        secret="attacker-attempted-hmac-secret",
        jwks_client=ec_key_pair["jwk_set"],
    )
    assert claims["sub"] == "usr_test_es256_001"


# ---------------------------------------------------------------------------
# 6. HS256 Backward Compatibility (Development / Legacy)
# ---------------------------------------------------------------------------

def test_hs256_valid_token_verification():
    """Verifies that HS256 continues to work cleanly with configured secret."""
    now = int(time.time())
    payload = {"sub": "usr_dev_hs256", "email": "dev@sentinelauth.io", "aud": "authenticated", "exp": now + 3600}
    token = jwt.encode(payload, DEFAULT_DEV_JWT_SECRET, algorithm="HS256")

    claims = verify_supabase_jwt(token, secret=DEFAULT_DEV_JWT_SECRET)
    assert claims["sub"] == "usr_dev_hs256"
    assert claims["email"] == "dev@sentinelauth.io"


def test_hs256_wrong_secret_rejection():
    """Verifies that an HS256 token signed with wrong secret is rejected."""
    now = int(time.time())
    payload = {"sub": "usr_forged", "aud": "authenticated", "exp": now + 3600}
    token = jwt.encode(payload, "wrong-hmac-secret-12345678901234567890", algorithm="HS256")

    with pytest.raises(AuthenticationError) as exc_info:
        verify_supabase_jwt(token, secret=DEFAULT_DEV_JWT_SECRET)

    assert exc_info.value.error_code == "invalid_signature"


# ---------------------------------------------------------------------------
# 7. Fail-Closed Error Handling (JWKS Outage & Missing Cryptography)
# ---------------------------------------------------------------------------

def test_jwks_client_failure_fails_closed(ec_key_pair):
    """Verifies that when JWKS retrieval fails, verification fails closed with AuthenticationError."""
    token = create_es256_token(ec_key_pair["private_key"], kid=ec_key_pair["kid"])

    class BrokenJWKSClient:
        def get_signing_key_from_jwt(self, t):
            raise PyJWKClientError("Connection refused by upstream JWKS server")

    with pytest.raises(AuthenticationError) as exc_info:
        verify_supabase_jwt(token, jwks_client=BrokenJWKSClient())

    assert exc_info.value.error_code == "invalid_key_id"
    assert "jwks" in str(exc_info.value).lower()


def test_missing_cryptography_engine_raises_configuration_error(ec_key_pair, monkeypatch):
    """Verifies that if cryptography library is absent, ES256 fails securely with ConfigurationError."""
    monkeypatch.setattr(auth_mod, "HAS_CRYPTOGRAPHY", False)

    token = create_es256_token(ec_key_pair["private_key"], kid=ec_key_pair["kid"])

    with pytest.raises(ConfigurationError) as exc_info:
        verify_supabase_jwt(token, jwks_client=ec_key_pair["jwk_set"])

    assert "cryptography" in str(exc_info.value).lower()


# ---------------------------------------------------------------------------
# 8. Full API Endpoint Integration with ES256 Token
# ---------------------------------------------------------------------------

def test_risk_evaluate_api_with_valid_es256_token(ec_key_pair, monkeypatch):
    """
    End-to-end integration test:
    POST /api/v1/risk/evaluate succeeds with HTTP 200 when a valid Supabase ES256 token is supplied.
    """
    token = create_es256_token(
        ec_key_pair["private_key"],
        kid=ec_key_pair["kid"],
        sub="usr_analyst_01",
        email="analyst@sentinelauth.io",
    )

    class MockJWKSClient:
        def get_signing_key_from_jwt(self, t):
            return ec_key_pair["jwk_set"][ec_key_pair["kid"]]

    monkeypatch.setattr(auth_mod, "get_jwks_client", lambda *args, **kwargs: MockJWKSClient())

    response = client.post(
        "/api/v1/risk/evaluate",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "userEmail": "analyst@sentinelauth.io",
            "ipAddress": "192.168.1.100",
            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "device": {"browser": "Chrome", "os": "Windows", "deviceType": "desktop"},
        },
    )

    assert response.status_code == 200
    data = response.json()
    assert "riskScore" in data
    assert "severity" in data
    assert response.headers.get("x-sentinel-auth-status") == "Authenticated"
    assert response.headers.get("x-sentinel-actor-id") == "usr_analyst_01"


def test_telemetry_login_api_with_valid_es256_token(ec_key_pair, monkeypatch):
    """
    End-to-end integration test:
    POST /api/v1/telemetry/login succeeds with HTTP 201 and records event for the authenticated actor.
    """
    token = create_es256_token(
        ec_key_pair["private_key"],
        kid=ec_key_pair["kid"],
        sub="usr_telemetry_02",
        email="security@sentinelauth.io",
    )

    class MockJWKSClient:
        def get_signing_key_from_jwt(self, t):
            return ec_key_pair["jwk_set"][ec_key_pair["kid"]]

    monkeypatch.setattr(auth_mod, "get_jwks_client", lambda *args, **kwargs: MockJWKSClient())

    response = client.post(
        "/api/v1/telemetry/login",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "email": "security@sentinelauth.io",
            "device": {"browser": "Edge", "os": "Windows", "deviceType": "desktop"},
        },
    )

    assert response.status_code == 201
    data = response.json()
    assert data["status"] in ("SUCCESS", "FLAGGED")
    assert "eventId" in data
    assert "riskScore" in data


def test_risk_evaluate_api_rejects_forged_es256_token(ec_key_pair, rogue_ec_key_pair, monkeypatch):
    """
    End-to-end integration test:
    POST /api/v1/risk/evaluate returns HTTP 401 when an attacker presents a forged ES256 token.
    """
    forged_token = create_es256_token(
        rogue_ec_key_pair["private_key"],
        kid=ec_key_pair["kid"],
        sub="attacker",
        email="attacker@darkweb.io",
    )

    class MockJWKSClient:
        def get_signing_key_from_jwt(self, t):
            return ec_key_pair["jwk_set"][ec_key_pair["kid"]]

    monkeypatch.setattr(auth_mod, "get_jwks_client", lambda *args, **kwargs: MockJWKSClient())

    response = client.post(
        "/api/v1/risk/evaluate",
        headers={"Authorization": f"Bearer {forged_token}"},
        json={"userEmail": "admin@sentinelauth.io", "ipAddress": "192.168.1.100"},
    )

    assert response.status_code == 401
    assert "Cryptographic authentication failure" in response.json()["detail"]
    assert 'Bearer error="invalid_signature"' in response.headers.get("www-authenticate", "")
