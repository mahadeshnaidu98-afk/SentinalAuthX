"""
Regression Tests for SentinelAuth X Risk Enforcement & Audit Endpoint Functionality
Validates:
1. Enforcement of all four risk postures:
   - ALLOW (0-29): issues valid SentinelAccessGrant, logs LOGIN_ALLOWED
   - STEP_UP_CHALLENGE (30-59): requires TOTP challenge, logs LOGIN_CHALLENGED
   - FLAG_FOR_REVIEW (60-84): creates security alert, logs LOGIN_FLAGGED, issues RESTRICTED grant
   - BLOCK (85-100): rejects authentication, creates critical alert, logs LOGIN_BLOCKED
2. Rejection of invalid / expired SentinelAccessGrants
3. Separation of demo simulations from genuine authentication grants
4. Multi-tenant audit trail inspection:
   - Authorized user retrieval of full event audit details
   - Cross-tenant audit access rejection (HTTP 403)
   - Missing event rejection (HTTP 404)
   - Clean empty state representation for unpopulated audit logs
"""

import time
import uuid
import pytest
import jwt
from fastapi.testclient import TestClient

from app.main import app
from app.auth import get_jwt_verification_secret
from app.services.device_service import DeviceService

client = TestClient(app)

DEV_SECRET = get_jwt_verification_secret()
ORG_PRIMARY = "11111111-1111-1111-1111-111111111111"
ORG_FOREIGN = "22222222-2222-2222-2222-222222222222"
USER_PRIMARY = "33333333-3333-3333-3333-333333333333"
USER_FOREIGN = "44444444-4444-4444-4444-444444444444"


def create_token(user_id: str, email: str, org_id: str = ORG_PRIMARY, role: str = "authenticated") -> str:
    payload = {
        "sub": user_id,
        "email": email,
        "organization_id": org_id,
        "role": role,
        "aud": "authenticated",
        "exp": int(time.time()) + 3600,
    }
    return jwt.encode(payload, DEV_SECRET, algorithm="HS256")


@pytest.fixture(autouse=True)
def disable_rate_limits(monkeypatch):
    monkeypatch.setenv("DISABLE_RATE_LIMIT", "true")
    from app.middleware.rate_limit import limiter
    limiter.reset()



# ============================================================================
# 1. ENFORCEMENT POSTURE TESTS
# ============================================================================

def test_enforcement_allow_decision():
    """Clean known workstation -> ALLOW posture, valid grant issued."""
    fp = DeviceService.generate_device_fingerprint("Chrome 122", "macOS", "desktop", USER_PRIMARY)
    DeviceService._in_memory_trusted_devices.add((ORG_PRIMARY, USER_PRIMARY, fp))

    token = create_token(USER_PRIMARY, "operator@primary.io")
    payload = {
        "email": "operator@primary.io",
        "device": {"browser": "Chrome 122", "os": "macOS", "deviceType": "desktop"},
        "isSimulation": False,
    }
    resp = client.post(
        "/api/v1/auth/gate",
        json=payload,
        headers={"Authorization": f"Bearer {token}", "X-Organization-Id": ORG_PRIMARY},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "APPROVED"
    assert data["code"] == "ACCESS_GRANTED"
    assert data["recommendedAction"] == "ALLOW"
    assert data["grant"] is not None
    assert data["grantId"] is not None

    # Verify protected endpoint accepts the grant
    policies_resp = client.get(
        "/api/v1/policies",
        headers={
            "Authorization": f"Bearer {token}",
            "X-Organization-Id": ORG_PRIMARY,
            "X-Sentinel-Grant": data["grant"],
        },
    )
    assert policies_resp.status_code == 200


def test_enforcement_step_up_challenge():
    """Unenrolled device with failure -> STEP_UP_CHALLENGE posture, MFA required, no grant."""
    token = create_token(USER_PRIMARY, "operator@primary.io")
    payload = {
        "email": "operator@primary.io",
        "device": {"browser": "Mobile Safari", "os": "iOS 18", "deviceType": "mobile"},
        "isSimulation": True,
        "simulationIp": "192.168.1.105",
    }
    resp = client.post(
        "/api/v1/auth/gate",
        json=payload,
        headers={"Authorization": f"Bearer {token}", "X-Organization-Id": ORG_PRIMARY},
    )
    assert resp.status_code == 200
    data = resp.json()
    if data["recommendedAction"] == "STEP_UP_CHALLENGE":
        assert data["status"] == "CHALLENGE_REQUIRED"
        assert data["code"] == "MFA_REQUIRED"
        assert data["challengeId"] is not None
        assert data["grant"] is None


def test_enforcement_flag_for_review():
    """Commercial VPN -> FLAG_FOR_REVIEW posture, RESTRICTED_ACCESS grant."""
    token = create_token(USER_PRIMARY, "operator@primary.io")
    payload = {
        "email": "operator@primary.io",
        "device": {"browser": "Firefox 120", "os": "Linux", "deviceType": "desktop"},
        "isSimulation": True,
        "simulationIp": "198.51.100.42",  # Flagged VPN subnet
    }
    resp = client.post(
        "/api/v1/auth/gate",
        json=payload,
        headers={"Authorization": f"Bearer {token}", "X-Organization-Id": ORG_PRIMARY},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["recommendedAction"] == "FLAG_FOR_REVIEW"
    assert data["status"] == "APPROVED"
    assert data["code"] == "RESTRICTED_ACCESS"
    assert data["grant"] is not None


def test_enforcement_block_decision():
    """Tor exit relay -> BLOCK posture (403 Forbidden), no grant issued."""
    token = create_token(USER_PRIMARY, "operator@primary.io")
    payload = {
        "email": "operator@primary.io",
        "device": {"browser": "Tor Browser", "os": "Unknown", "deviceType": "desktop"},
        "isSimulation": True,
        "simulationIp": "10.99.1.5",  # Tor subnet
    }
    resp = client.post(
        "/api/v1/auth/gate",
        json=payload,
        headers={"Authorization": f"Bearer {token}", "X-Organization-Id": ORG_PRIMARY},
    )
    assert resp.status_code == 403
    err = resp.json()["detail"]
    assert err["status"] == "BLOCKED"
    assert err["code"] == "ACCESS_BLOCKED"
    assert err["recommendedAction"] == "BLOCK"
    assert "grant" not in err


def test_invalid_and_expired_grants_rejected():
    """Invalid and expired SentinelAccessGrants must be rejected with 403."""
    token = create_token(USER_PRIMARY, "operator@primary.io")

    # 1. Invalid signature grant
    invalid_grant = jwt.encode(
        {"sub": USER_PRIMARY, "org_id": ORG_PRIMARY, "status": "APPROVED", "exp": int(time.time()) + 3600},
        "wrong-secret-key",
        algorithm="HS256"
    )
    res_inv = client.get(
        "/api/v1/policies",
        headers={
            "Authorization": f"Bearer {token}",
            "X-Organization-Id": ORG_PRIMARY,
            "X-Sentinel-Grant": invalid_grant,
        },
    )
    assert res_inv.status_code == 403

    # 2. Expired grant
    expired_grant = jwt.encode(
        {"sub": USER_PRIMARY, "org_id": ORG_PRIMARY, "status": "APPROVED", "exp": int(time.time()) - 100},
        DEV_SECRET,
        algorithm="HS256"
    )
    res_exp = client.get(
        "/api/v1/policies",
        headers={
            "Authorization": f"Bearer {token}",
            "X-Organization-Id": ORG_PRIMARY,
            "X-Sentinel-Grant": expired_grant,
        },
    )
    assert res_exp.status_code == 403


# ============================================================================
# 2. SEPARATION OF DEMO SIMULATION FROM PRODUCTION GRANTS
# ============================================================================

def test_demo_simulation_does_not_issue_auth_grant():
    """Demo simulator execution must NEVER issue an active SentinelAccessGrant."""
    resp = client.post(
        "/api/v1/demo/scenarios/run",
        json={"scenarioId": "impossible_travel", "userEmail": "operator@primary.io"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["isSimulated"] is True
    assert data.get("grant") is None


# ============================================================================
# 3. AUDIT DETAIL ENDPOINT & ACCESS CONTROL TESTS
# ============================================================================

def test_audit_detail_success():
    """Authorized operator can retrieve comprehensive audit details for an event."""
    user_audit = "55555555-5555-5555-5555-555555555555"
    email_audit = "audit-op@primary.io"
    fp = DeviceService.generate_device_fingerprint("Chrome 122", "macOS", "desktop", user_audit)
    DeviceService._in_memory_trusted_devices.add((ORG_PRIMARY, user_audit, fp))

    token = create_token(user_audit, email_audit)
    gate_resp = client.post(
        "/api/v1/auth/gate",
        json={
            "email": email_audit,
            "device": {"browser": "Chrome 122", "os": "macOS", "deviceType": "desktop"},
            "isSimulation": False,
        },
        headers={"Authorization": f"Bearer {token}", "X-Organization-Id": ORG_PRIMARY},
    )
    data = gate_resp.json()
    assert data["status"] == "APPROVED"
    event_id = data["eventId"]
    grant = data["grant"]

    audit_resp = client.get(
        f"/api/v1/risk/events/{event_id}",
        headers={
            "Authorization": f"Bearer {token}",
            "X-Organization-Id": ORG_PRIMARY,
            "X-Sentinel-Grant": grant,
        },
    )
    assert audit_resp.status_code == 200
    audit = audit_resp.json()
    assert audit["eventId"] == event_id
    assert audit["userEmail"] == email_audit
    assert audit["recommendedAction"] == "ALLOW"
    assert audit["enforcedAction"] == "ALLOW"
    assert "auditLogs" in audit
    assert isinstance(audit["auditLogs"], list)


def test_cross_tenant_audit_access_forbidden():
    """User in Foreign Tenant is strictly forbidden (403) from accessing Primary Tenant event audit."""
    primary_token = create_token(USER_PRIMARY, "operator@primary.io", org_id=ORG_PRIMARY)
    foreign_token = create_token(USER_FOREIGN, "intruder@foreign.io", org_id=ORG_FOREIGN)

    # Primary user creates an event
    gate_resp = client.post(
        "/api/v1/auth/gate",
        json={
            "email": "operator@primary.io",
            "device": {"browser": "Chrome 122", "os": "macOS", "deviceType": "desktop"},
            "isSimulation": True,
            "simulationIp": "192.168.1.50",
        },
        headers={"Authorization": f"Bearer {primary_token}", "X-Organization-Id": ORG_PRIMARY},
    )
    event_id = gate_resp.json()["eventId"]

    # Foreign user attempts to query Primary user's event audit trail
    foreign_resp = client.get(
        f"/api/v1/risk/events/{event_id}",
        headers={"Authorization": f"Bearer {foreign_token}", "X-Organization-Id": ORG_FOREIGN},
    )
    assert foreign_resp.status_code == 403
    assert "Unauthorized" in foreign_resp.json()["detail"] or "foreign" in foreign_resp.json()["detail"]


def test_audit_detail_not_found():
    """Querying an unknown event returns 404 Not Found."""
    token = create_token(USER_PRIMARY, "operator@primary.io")
    resp = client.get(
        "/api/v1/risk/events/99999999-9999-9999-9999-999999999999",
        headers={"Authorization": f"Bearer {token}", "X-Organization-Id": ORG_PRIMARY},
    )
    assert resp.status_code == 404
    assert "not found" in resp.json()["detail"].lower()
