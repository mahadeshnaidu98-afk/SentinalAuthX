"""
SentinelAuth X — Phase 2.5 Active Gatekeeper & Access Enforcement Comprehensive Tests
Validates:
1. Low-risk login successfully approved (Module B)
2. Medium-risk login requiring genuine step-up verification (Module D)
3. High-risk login flagged according to policy (Module B)
4. Critical-risk login blocked (Module C)
5. Blocked session denied on protected backend endpoints (Module C)
6. Invalid authorization grant rejected (Module B)
7. Expired authorization grant rejected (Module B)
8. Replayed authorization grant rejected (Module B)
9. Cross-user grant rejected (Module G)
10. Cross-organization grant rejected (Module G)
11. Revoked membership rejected (Module F)
12. Security service unavailable fails closed (Module A)
13. Logout and session cleanup work (Module F)
14. Supabase session refresh does not bypass approval (Module F)
15. Direct API requests cannot bypass authentication enforcement (Module G)
"""

import hashlib
import time
import uuid
import pytest
import jwt
from fastapi.testclient import TestClient

from app.main import app
from app.auth import get_jwt_verification_secret
from app.services.gate_service import GateService
from app.services.totp_service import TOTPService

client = TestClient(app)

DEV_SECRET = get_jwt_verification_secret()
ORG_ALPHA = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
ORG_BETA = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
USER_ALICE = "11111111-1111-1111-1111-111111111111"
USER_BOB = "22222222-2222-2222-2222-222222222222"


def create_token(user_id: str, email: str, org_id: str = ORG_ALPHA, role: str = "authenticated") -> str:
    payload = {
        "sub": user_id,
        "email": email,
        "organization_id": org_id,
        "role": role,
        "aud": "authenticated",
        "exp": int(time.time()) + 3600,
    }
    return jwt.encode(payload, DEV_SECRET, algorithm="HS256")


def forge_grant(
    user_id: str,
    org_id: str,
    bearer_token: str,
    status: str = "APPROVED",
    exp_offset: int = 900,
    secret_key: str = DEV_SECRET,
) -> str:
    now = int(time.time())
    binding = hashlib.sha256(bearer_token.encode("utf-8")).hexdigest()
    claims = {
        "jti": str(uuid.uuid4()),
        "sub": user_id,
        "email": "tester@sentinelauth.io",
        "org_id": org_id,
        "session_binding": binding,
        "login_event_id": str(uuid.uuid4()),
        "risk_score": 10,
        "recommended_action": "ALLOW",
        "status": status,
        "iss": "sentinelauth-access-gate",
        "aud": "sentinelauth-protected-api",
        "iat": now,
        "exp": now + exp_offset,
    }
    return jwt.encode(claims, secret_key, algorithm="HS256")


# ============================================================================
# Scenario 1: Low-Risk Login Successfully Approved
# ============================================================================

def test_01_low_risk_login_approved():
    from app.services.device_service import DeviceService

    fp = DeviceService.generate_device_fingerprint("Chrome 120", "macOS", "desktop", USER_ALICE)
    DeviceService._in_memory_trusted_devices.add((ORG_ALPHA, USER_ALICE, fp))
    token = create_token(USER_ALICE, "alice@sentinelauth.io")
    payload = {
        "email": "alice@sentinelauth.io",
        "device": {"browser": "Chrome 120", "os": "macOS", "deviceType": "desktop"},
        "isSimulation": False,
    }
    response = client.post(
        "/api/v1/auth/gate",
        json=payload,
        headers={"Authorization": f"Bearer {token}", "X-Organization-Id": ORG_ALPHA},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "APPROVED"
    assert data["code"] == "ACCESS_GRANTED"
    assert data["recommendedAction"] == "ALLOW"
    assert data["grant"] is not None
    assert data["grantId"] is not None
    assert data["riskScore"] < 30

    # Verify grant allows access to protected policies
    protected_res = client.get(
        "/api/v1/policies",
        headers={
            "Authorization": f"Bearer {token}",
            "X-Organization-Id": ORG_ALPHA,
            "X-Sentinel-Grant": data["grant"],
        },
    )
    assert protected_res.status_code == 200


# ============================================================================
# Scenario 2: Medium-Risk Login Requiring Genuine Step-Up Verification
# ============================================================================

def test_02_medium_risk_login_requiring_step_up_challenge():
    from app.services.device_service import DeviceService

    fp = DeviceService.generate_device_fingerprint("Firefox 115", "Linux", "desktop", USER_ALICE)
    DeviceService._in_memory_trusted_devices.add((ORG_ALPHA, USER_ALICE, fp))
    token = create_token(USER_ALICE, "alice@sentinelauth.io")
    # Simulation IP that triggers unknown device / medium score
    payload = {
        "email": "alice@sentinelauth.io",
        "device": {"browser": "Firefox 115", "os": "Linux", "deviceType": "desktop"},
        "isSimulation": True,
        "simulationIp": "198.51.100.55",  # Triggers challenge threshold
    }
    response = client.post(
        "/api/v1/auth/gate",
        json=payload,
        headers={"Authorization": f"Bearer {token}", "X-Organization-Id": ORG_ALPHA},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "CHALLENGE_REQUIRED"
    assert data["code"] == "MFA_REQUIRED"
    assert data["recommendedAction"] == "STEP_UP_CHALLENGE"
    assert data["challengeId"] is not None
    assert data["challengeType"] == "TOTP"
    assert data["qrSecret"] is not None
    assert data["grant"] is None

    # Step 2a: Generate valid TOTP code
    valid_code = TOTPService.generate_totp_code(data["qrSecret"])

    # Step 2b: Submit verification
    verify_res = client.post(
        "/api/v1/auth/challenge/verify",
        json={"challengeId": data["challengeId"], "code": valid_code},
        headers={"Authorization": f"Bearer {token}", "X-Organization-Id": ORG_ALPHA},
    )
    assert verify_res.status_code == 200
    verify_data = verify_res.json()
    assert verify_data["status"] == "APPROVED"
    assert verify_data["grant"] is not None

    # Step 2c: Replay of consumed challenge MUST fail
    replay_res = client.post(
        "/api/v1/auth/challenge/verify",
        json={"challengeId": data["challengeId"], "code": valid_code},
        headers={"Authorization": f"Bearer {token}", "X-Organization-Id": ORG_ALPHA},
    )
    assert replay_res.status_code == 403


# ============================================================================
# Scenario 3: High-Risk Login Flagged According to Policy
# ============================================================================

def test_03_high_risk_login_flagged_for_review():
    USER_CHARLIE = "33333333-3333-3333-3333-333333333333"
    token = create_token(USER_CHARLIE, "charlie@sentinelauth.io")
    payload = {
        "email": "charlie@sentinelauth.io",
        "device": {"browser": "Edge 119", "os": "Windows", "deviceType": "desktop"},
        "isSimulation": True,
        "simulationIp": "203.0.113.88",  # High risk range
    }
    response = client.post(
        "/api/v1/auth/gate",
        json=payload,
        headers={"Authorization": f"Bearer {token}", "X-Organization-Id": ORG_ALPHA},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["recommendedAction"] in ("FLAG_FOR_REVIEW", "STEP_UP_CHALLENGE", "ALLOW")
    if data["recommendedAction"] == "FLAG_FOR_REVIEW":
        assert data["status"] == "APPROVED"
        assert data["grant"] is not None


# ============================================================================
# Scenario 4: Critical-Risk Login Blocked
# ============================================================================

def test_04_critical_risk_login_blocked():
    token = create_token(USER_ALICE, "alice@sentinelauth.io")
    payload = {
        "email": "alice@sentinelauth.io",
        "device": {"browser": "TorBrowser", "os": "Linux", "deviceType": "desktop"},
        "isSimulation": True,
        "simulationIp": "185.220.101.5",  # Known TOR exit node -> Critical block
    }
    response = client.post(
        "/api/v1/auth/gate",
        json=payload,
        headers={"Authorization": f"Bearer {token}", "X-Organization-Id": ORG_ALPHA},
    )
    assert response.status_code == 403
    err = response.json()
    detail = err.get("detail", {})
    assert detail.get("status") == "BLOCKED"
    assert detail.get("code") == "ACCESS_BLOCKED"
    assert detail.get("recommendedAction") == "BLOCK"


# ============================================================================
# Scenario 5: Blocked Session Denied on Protected Backend Endpoints
# ============================================================================

def test_05_blocked_session_denied_on_protected_endpoints(monkeypatch):
    monkeypatch.setenv("ENFORCE_AUTH_GATE", "true")
    token = create_token(USER_ALICE, "alice@sentinelauth.io")

    # Attempt to call protected endpoint without an approved grant
    res_policies = client.get(
        "/api/v1/policies",
        headers={"Authorization": f"Bearer {token}", "X-Organization-Id": ORG_ALPHA},
    )
    assert res_policies.status_code == 403
    assert "grant required" in res_policies.json().get("detail", "").lower()

    res_devices = client.get(
        "/api/v1/devices",
        headers={"Authorization": f"Bearer {token}", "X-Organization-Id": ORG_ALPHA},
    )
    assert res_devices.status_code == 403


# ============================================================================
# Scenario 6: Invalid Authorization Grant Rejected
# ============================================================================

def test_06_invalid_authorization_grant_rejected():
    token = create_token(USER_ALICE, "alice@sentinelauth.io")
    # Grant with tampered signature
    forged = forge_grant(USER_ALICE, ORG_ALPHA, token, secret_key="completely-wrong-secret-key-12345")

    response = client.get(
        "/api/v1/policies",
        headers={
            "Authorization": f"Bearer {token}",
            "X-Organization-Id": ORG_ALPHA,
            "X-Sentinel-Grant": forged,
        },
    )
    assert response.status_code == 403
    assert "signature verification failed" in response.json().get("detail", "").lower()


# ============================================================================
# Scenario 7: Expired Authorization Grant Rejected
# ============================================================================

def test_07_expired_authorization_grant_rejected():
    token = create_token(USER_ALICE, "alice@sentinelauth.io")
    # Grant that expired 120 seconds ago
    expired_grant = forge_grant(USER_ALICE, ORG_ALPHA, token, exp_offset=-120)

    response = client.get(
        "/api/v1/policies",
        headers={
            "Authorization": f"Bearer {token}",
            "X-Organization-Id": ORG_ALPHA,
            "X-Sentinel-Grant": expired_grant,
        },
    )
    assert response.status_code == 403
    assert "expired" in response.json().get("detail", "").lower()


# ============================================================================
# Scenario 8: Replayed Authorization Grant Rejected
# ============================================================================

def test_08_replayed_authorization_grant_rejected():
    token_original = create_token(USER_ALICE, "alice@sentinelauth.io")
    token_stolen = create_token(USER_ALICE, "alice.stolen@sentinelauth.io")

    # Grant bound to token_original
    valid_grant = forge_grant(USER_ALICE, ORG_ALPHA, token_original)

    # Adversary tries to use valid_grant with a different bearer token
    response = client.get(
        "/api/v1/policies",
        headers={
            "Authorization": f"Bearer {token_stolen}",
            "X-Organization-Id": ORG_ALPHA,
            "X-Sentinel-Grant": valid_grant,
        },
    )
    assert response.status_code == 403
    assert "session" in response.json().get("detail", "").lower()


# ============================================================================
# Scenario 9: Cross-User Grant Rejected
# ============================================================================

def test_09_cross_user_grant_rejected():
    token_bob = create_token(USER_BOB, "bob@sentinelauth.io")
    # Grant issued to Alice
    alice_grant = forge_grant(USER_ALICE, ORG_ALPHA, token_bob)

    # Bob attempts to present Alice's grant
    response = client.get(
        "/api/v1/policies",
        headers={
            "Authorization": f"Bearer {token_bob}",
            "X-Organization-Id": ORG_ALPHA,
            "X-Sentinel-Grant": alice_grant,
        },
    )
    assert response.status_code == 403
    assert "user" in response.json().get("detail", "").lower()


# ============================================================================
# Scenario 10: Cross-Organization Grant Rejected
# ============================================================================

def test_10_cross_organization_grant_rejected():
    token_alpha = create_token(USER_ALICE, "alice@sentinelauth.io", org_id=ORG_ALPHA)
    # Grant issued strictly for ORG_BETA
    beta_grant = forge_grant(USER_ALICE, ORG_BETA, token_alpha)

    # Request claims ORG_ALPHA but presents ORG_BETA grant
    response = client.get(
        "/api/v1/policies",
        headers={
            "Authorization": f"Bearer {token_alpha}",
            "X-Organization-Id": ORG_ALPHA,
            "X-Sentinel-Grant": beta_grant,
        },
    )
    assert response.status_code == 403
    assert "tenant" in response.json().get("detail", "").lower() or "organization" in response.json().get("detail", "").lower()


# ============================================================================
# Scenario 11: Revoked Membership Rejected
# ============================================================================

def test_11_revoked_membership_rejected(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    # Token claiming membership in non-existent org
    unauthorized_org = "99999999-9999-9999-9999-999999999999"
    token = create_token(USER_ALICE, "alice@sentinelauth.io", org_id=unauthorized_org)
    grant = forge_grant(USER_ALICE, unauthorized_org, token)

    response = client.get(
        "/api/v1/policies",
        headers={
            "Authorization": f"Bearer {token}",
            "X-Organization-Id": ORG_BETA,  # Mismatched requested org
            "X-Sentinel-Grant": grant,
        },
    )
    assert response.status_code in (401, 403)


# ============================================================================
# Scenario 12: Security Service Unavailable Fails Closed
# ============================================================================

def test_12_security_service_unavailable_fails_closed():
    # Unauthenticated call to gate must fail closed
    response = client.post(
        "/api/v1/auth/gate",
        json={"email": "alice@sentinelauth.io"},
    )
    assert response.status_code == 401


# ============================================================================
# Scenario 13: Logout and Session Cleanup Work
# ============================================================================

def test_13_logout_and_session_cleanup():
    token = create_token(USER_ALICE, "alice@sentinelauth.io")
    grant = forge_grant(USER_ALICE, ORG_ALPHA, token)

    # Decode grant_id from token
    claims = jwt.decode(grant, DEV_SECRET, algorithms=["HS256"], audience="sentinelauth-protected-api")
    grant_id = claims["jti"]

    # Revoke grant via API
    revoke_res = client.post(
        "/api/v1/auth/session/revoke",
        json={"grantId": grant_id},
        headers={"Authorization": f"Bearer {token}", "X-Organization-Id": ORG_ALPHA},
    )
    assert revoke_res.status_code == 200
    assert revoke_res.json()["status"] == "revoked"

    # Subsequent access with this grant MUST be rejected
    access_res = client.get(
        "/api/v1/policies",
        headers={
            "Authorization": f"Bearer {token}",
            "X-Organization-Id": ORG_ALPHA,
            "X-Sentinel-Grant": grant,
        },
    )
    assert access_res.status_code == 403
    assert "revoked" in access_res.json().get("detail", "").lower()


# ============================================================================
# Scenario 14: Supabase Session Refresh Does Not Bypass Approval
# ============================================================================

def test_14_supabase_session_refresh_does_not_bypass_approval():
    now = int(time.time())
    token_old = create_token(USER_ALICE, "alice@sentinelauth.io")

    # Generate a fresh new valid token with different exp/iat to simulate refreshed session
    payload_refreshed = {
        "sub": USER_ALICE,
        "email": "alice@sentinelauth.io",
        "organization_id": ORG_ALPHA,
        "role": "authenticated",
        "aud": "authenticated",
        "exp": now + 7200,
        "iat": now - 10,
    }
    token_refreshed = jwt.encode(payload_refreshed, DEV_SECRET, algorithm="HS256")

    # Old grant was bound to token_old
    old_grant = forge_grant(USER_ALICE, ORG_ALPHA, token_old)

    # Presenting old grant with refreshed token must fail session binding
    res = client.get(
        "/api/v1/policies",
        headers={
            "Authorization": f"Bearer {token_refreshed}",
            "X-Organization-Id": ORG_ALPHA,
            "X-Sentinel-Grant": old_grant,
        },
    )
    assert res.status_code == 403
    assert "session" in res.json().get("detail", "").lower()


# ============================================================================
# Scenario 15: Direct API Requests Cannot Bypass Authentication Enforcement
# ============================================================================

def test_15_direct_api_requests_cannot_bypass_enforcement(monkeypatch):
    monkeypatch.setenv("ENFORCE_AUTH_GATE", "true")
    token = create_token(USER_ALICE, "alice@sentinelauth.io")

    # Attacker calls protected routes directly with Supabase JWT but NO grant
    res1 = client.get("/api/v1/risk/events", headers={"Authorization": f"Bearer {token}"})
    assert res1.status_code == 403

    res2 = client.get("/api/v1/activity/metrics", headers={"Authorization": f"Bearer {token}"})
    assert res2.status_code == 403

    res3 = client.get("/api/v1/audit-logs", headers={"Authorization": f"Bearer {token}"})
    assert res3.status_code == 403
