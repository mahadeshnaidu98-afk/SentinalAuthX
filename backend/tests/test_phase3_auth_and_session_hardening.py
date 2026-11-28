"""
SentinelAuth X — Phase 3 Test Suite: Authentication & Session Hardening.
Tests dual-key HMAC rotation, grant versioning, emergency recovery codes, and brute-force lockout.
"""

import os
import time
import pytest
from httpx import AsyncClient, ASGITransport
from app.main import app
from app.services.gate_service import GateService
from app.services.totp_service import TOTPService
from app.auth import DEFAULT_DEV_JWT_SECRET
import jwt


def generate_dev_jwt(user_id: str, email: str, org_id: str) -> str:
    payload = {
        "sub": user_id,
        "email": email,
        "aud": "authenticated",
        "role": "authenticated",
        "organization_id": org_id,
        "exp": int(time.time()) + 3600,
        "app_metadata": {"organization_id": org_id},
    }
    return jwt.encode(payload, DEFAULT_DEV_JWT_SECRET, algorithm="HS256")


@pytest.mark.asyncio
async def test_dual_key_hmac_rotation():
    """Verifies that grants signed under an older secret still verify when rotated."""
    old_secret = "old-secret-key-111111111111111111111111111"
    new_secret = "new-secret-key-222222222222222222222222222"

    actor = {"id": "user-rot-1", "email": "rotate@test.com"}
    org_id = "org-rot-alpha"

    # 1. Sign grant with old secret
    os.environ["SENTINEL_GRANT_SECRET_CURRENT"] = old_secret
    os.environ.pop("SENTINEL_GRANT_SECRET_PREVIOUS", None)

    grant_old = await GateService.create_authorization_grant(
        db=None,
        actor=actor,
        organization_id=org_id,
        login_event_id=None,
        risk_score=15,
        recommended_action="ALLOW",
        bearer_token=None,
    )
    token_old = grant_old["grant"]

    # 2. Verify with old secret succeeds
    claims = await GateService.verify_authorization_grant(token_old)
    assert claims["sub"] == "user-rot-1"
    assert claims.get("v") == 1  # Grant versioning verified

    # 3. Rotate secrets: current becomes new, previous becomes old
    os.environ["SENTINEL_GRANT_SECRET_CURRENT"] = new_secret
    os.environ["SENTINEL_GRANT_SECRET_PREVIOUS"] = old_secret

    # Verify that token signed with old secret still succeeds via previous key fallback
    claims_rotated = await GateService.verify_authorization_grant(token_old)
    assert claims_rotated["sub"] == "user-rot-1"

    # 4. Sign new grant with new secret
    grant_new = await GateService.create_authorization_grant(
        db=None,
        actor=actor,
        organization_id=org_id,
        login_event_id=None,
        risk_score=10,
        recommended_action="ALLOW",
        bearer_token=None,
    )
    token_new = grant_new["grant"]

    # Verify new grant works with new secret
    claims_new = await GateService.verify_authorization_grant(token_new)
    assert claims_new["sub"] == "user-rot-1"

    # Reset environment
    os.environ.pop("SENTINEL_GRANT_SECRET_CURRENT", None)
    os.environ.pop("SENTINEL_GRANT_SECRET_PREVIOUS", None)


@pytest.mark.asyncio
async def test_mfa_recovery_codes_generation_and_consumption():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        org_id = "test-org-alpha"
        token = generate_dev_jwt("alice-recovery", "alice.rec@test.com", org_id)
        headers = {"Authorization": f"Bearer {token}", "X-Organization-Id": org_id}

        # 1. Generate recovery codes
        gen_resp = await client.post("/api/v1/auth/recovery-codes/generate", headers=headers)
        assert gen_resp.status_code == 200, gen_resp.text
        data = gen_resp.json()
        assert data["count"] == 10
        recovery_codes = data["recoveryCodes"]
        assert len(recovery_codes) == 10

        test_code = recovery_codes[0]

        # 2. Trigger step-up challenge via /api/v1/auth/gate
        gate_resp = await client.post(
            "/api/v1/auth/gate",
            headers=headers,
            json={
                "email": "alice.rec@test.com",
                "isSimulation": False,
            },
        )
        assert gate_resp.status_code == 200
        gate_data = gate_resp.json()
        assert gate_data["status"] == "CHALLENGE_REQUIRED"
        challenge_id = gate_data["challengeId"]

        # 3. Verify challenge using emergency recovery code
        rec_verify_resp = await client.post(
            "/api/v1/auth/recovery-codes/verify",
            headers=headers,
            json={"challengeId": challenge_id, "recoveryCode": test_code},
        )
        assert rec_verify_resp.status_code == 200, rec_verify_resp.text
        rec_data = rec_verify_resp.json()
        assert rec_data["status"] == "APPROVED"
        assert rec_data["code"] == "RECOVERY_CODE_VERIFIED"
        assert "grant" in rec_data

        # 4. Attempt to reuse the same recovery code on a new challenge (Single-use enforcement)
        gate_resp2 = await client.post(
            "/api/v1/auth/gate",
            headers=headers,
            json={"email": "alice.rec@test.com", "isSimulation": False},
        )
        challenge_id2 = gate_resp2.json()["challengeId"]

        reuse_resp = await client.post(
            "/api/v1/auth/recovery-codes/verify",
            headers=headers,
            json={"challengeId": challenge_id2, "recoveryCode": test_code},
        )
        assert reuse_resp.status_code == 400
        assert "already used" in reuse_resp.text.lower() or "invalid" in reuse_resp.text.lower()


@pytest.mark.asyncio
async def test_brute_force_account_lockout():
    """Tests that repeated failed challenge attempts lock the account."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        org_id = "test-org-alpha"
        token = generate_dev_jwt("brute-target", "target@test.com", org_id)
        headers = {"Authorization": f"Bearer {token}", "X-Organization-Id": org_id}

        # Create challenge (new/unknown device -> score 30 -> STEP_UP_CHALLENGE)
        gate_resp = await client.post(
            "/api/v1/auth/gate",
            headers=headers,
            json={"email": "target@test.com", "isSimulation": False},
        )
        challenge_id = gate_resp.json()["challengeId"]

        # Submit 3 wrong attempts to exhaust challenge attempts
        for attempt in range(1, 3):
            bad_resp = await client.post(
                "/api/v1/auth/challenge/verify",
                headers=headers,
                json={"challengeId": challenge_id, "code": "000000"},
            )
            assert bad_resp.status_code in (400, 403)

        # 3rd attempt burns the challenge
        burn_resp = await client.post(
            "/api/v1/auth/challenge/verify",
            headers=headers,
            json={"challengeId": challenge_id, "code": "000000"},
        )
        assert burn_resp.status_code == 403
        assert "locked" in burn_resp.text.lower()
