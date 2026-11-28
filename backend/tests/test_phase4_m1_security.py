"""
SentinelAuth X — Phase 4 Milestone 1 (M1) Security Hardening Tests.

Covers with a real SQLAlchemy AsyncSession (SQLite):
  - M1-A: Real Trusted Device Verification in /api/v1/auth/gate
  - M1-B: Account Lockout Enforcement (/auth/gate, /telemetry/failed-login, /auth/lockouts/{id}/unlock)
  - M1-C: API-Level Organization RBAC (owner, admin, analyst, viewer, cross-tenant, role switching)
"""

import time
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.auth import get_jwt_verification_secret
from app.db.base import Base
from app.db.models import (
    AccountLockoutDB,
    AuditLogDB,
    OrganizationDB,
    OrganizationMemberDB,
    SecurityAlertDB,
    TrustedDeviceDB,
)
from app.db.session import get_db
from app.main import app
from app.services.device_service import DeviceService
from app.services.gate_service import GateService

ORG_A = "aaaaaaaa-0000-0000-0000-000000000001"
ORG_B = "bbbbbbbb-0000-0000-0000-000000000002"

USR_OWNER = "11111111-0000-0000-0000-000000000001"
USR_ADMIN = "22222222-0000-0000-0000-000000000002"
USR_ANALYST = "33333333-0000-0000-0000-000000000003"
USR_VIEWER = "44444444-0000-0000-0000-000000000004"
USR_OUTSIDER = "55555555-0000-0000-0000-000000000005"

DEV_SECRET = get_jwt_verification_secret()


def make_jwt(user_id: str, email: str, org_id: str = ORG_A, extra: dict | None = None) -> str:
    now = int(time.time())
    payload = {
        "sub": user_id,
        "email": email,
        "organization_id": org_id,
        "role": "authenticated",
        "aud": "authenticated",
        "iat": now - 5,
        "exp": now + 3600,
    }
    if extra:
        payload.update(extra)
    return jwt.encode(payload, DEV_SECRET, algorithm="HS256")


def make_grant(user_id: str, email: str, org_id: str, bearer_token: str) -> str:
    secret = GateService.get_grant_signing_secret()
    now = int(time.time())
    payload = {
        "v": 1,
        "jti": str(uuid.uuid4()),
        "sub": user_id,
        "email": email,
        "org_id": org_id,
        "session_binding": GateService.compute_session_binding(bearer_token),
        "risk_score": 10,
        "recommended_action": "ALLOW",
        "status": "APPROVED",
        "iss": "sentinelauth-access-gate",
        "aud": "sentinelauth-protected-api",
        "iat": now - 5,
        "exp": now + 900,
    }
    return jwt.encode(payload, secret, algorithm="HS256")


@pytest_asyncio.fixture
async def m1_db_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    async with factory() as seed:
        seed.add_all([
            OrganizationDB(id=ORG_A, name="Org Alpha"),
            OrganizationDB(id=ORG_B, name="Org Beta"),
            OrganizationMemberDB(organization_id=ORG_A, user_id=USR_OWNER, role="owner"),
            OrganizationMemberDB(organization_id=ORG_A, user_id=USR_ADMIN, role="admin"),
            OrganizationMemberDB(organization_id=ORG_A, user_id=USR_ANALYST, role="analyst"),
            OrganizationMemberDB(organization_id=ORG_A, user_id=USR_VIEWER, role="viewer"),
            # USR_OWNER is viewer in ORG_B (tests org context switching)
            OrganizationMemberDB(organization_id=ORG_B, user_id=USR_OWNER, role="viewer"),
            OrganizationMemberDB(organization_id=ORG_B, user_id=USR_OUTSIDER, role="owner"),
            SecurityAlertDB(
                id="alert-a-1",
                organization_id=ORG_A,
                user_email="viewer@alpha.test",
                alert_type="HIGH_RISK_LOGIN",
                severity="high",
                title="Test Alert",
                description="Test alert in Org A",
            ),
            TrustedDeviceDB(
                id="dev-rec-a-1",
                organization_id=ORG_A,
                user_id=USR_OWNER,
                device_id=DeviceService.generate_device_fingerprint("Chrome 120", "macOS", "desktop", USR_OWNER),
                device_name="Chrome 120 on macOS",
                browser="Chrome 120",
                os="macOS",
                ip_address="127.0.0.1",
                is_trusted=True,
            ),
            TrustedDeviceDB(
                id="dev-rec-a-revoked",
                organization_id=ORG_A,
                user_id=USR_OWNER,
                device_id=DeviceService.generate_device_fingerprint("Safari 17", "macOS", "desktop", USR_OWNER),
                device_name="Safari 17 on macOS",
                browser="Safari 17",
                os="macOS",
                ip_address="127.0.0.1",
                is_trusted=False,
            ),
        ])
        await seed.commit()

    async def override_get_db():
        async with factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield factory
    finally:
        app.dependency_overrides.pop(get_db, None)
        await engine.dispose()


# =============================================================================
# M1-A: Real Trusted Device Verification
# =============================================================================

@pytest.mark.asyncio
async def test_m1a_trusted_device_recognized_and_unknown_or_revoked_rejected(m1_db_session):
    token = make_jwt(USR_OWNER, "owner@alpha.test", ORG_A)
    headers = {"Authorization": f"Bearer {token}", "X-Organization-Id": ORG_A}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Previously trusted device -> isKnownDevice=True -> score 10 -> ALLOW
        res_trusted = await client.post(
            "/api/v1/auth/gate",
            headers=headers,
            json={
                "email": "owner@alpha.test",
                "device": {"browser": "Chrome 120", "os": "macOS", "deviceType": "desktop"},
            },
        )
        assert res_trusted.status_code == 200
        assert res_trusted.json()["recommendedAction"] == "ALLOW"
        assert res_trusted.json()["riskScore"] == 10

        # 2. Unknown device (even if client sends spoofed isKnownDevice=True) -> score 30 -> STEP_UP_CHALLENGE
        res_unknown = await client.post(
            "/api/v1/auth/gate",
            headers=headers,
            json={
                "email": "owner@alpha.test",
                "isKnownDevice": True,
                "device": {"browser": "Brave 1.60", "os": "Windows 11", "deviceType": "desktop"},
            },
        )
        assert res_unknown.status_code == 200
        assert res_unknown.json()["recommendedAction"] == "STEP_UP_CHALLENGE"
        assert res_unknown.json()["riskScore"] == 30
        assert any(f["id"] == "FACTOR-DEV-UNRECOGNIZED" for f in res_unknown.json()["triggeredFactors"])

        # 3. Revoked device -> not trusted -> STEP_UP_CHALLENGE
        res_revoked = await client.post(
            "/api/v1/auth/gate",
            headers=headers,
            json={
                "email": "owner@alpha.test",
                "device": {"browser": "Safari 17", "os": "macOS", "deviceType": "desktop"},
            },
        )
        assert res_revoked.status_code == 200
        assert res_revoked.json()["recommendedAction"] == "STEP_UP_CHALLENGE"
        assert any(f["id"] == "FACTOR-DEV-UNRECOGNIZED" for f in res_revoked.json()["triggeredFactors"])


@pytest.mark.asyncio
async def test_m1a_device_isolation_and_missing_or_malformed_fingerprints(m1_db_session):
    async with m1_db_session() as session:
        # Device belonging to USR_OWNER in ORG_A must NOT be trusted for USR_ADMIN in ORG_A
        assert await DeviceService.resolve_gate_device_trust(
            session, ORG_A, USR_ADMIN, {"browser": "Chrome 120", "os": "macOS", "deviceType": "desktop"}
        ) is False

        # Device belonging to USR_OWNER in ORG_A must NOT be trusted in ORG_B
        assert await DeviceService.resolve_gate_device_trust(
            session, ORG_B, USR_OWNER, {"browser": "Chrome 120", "os": "macOS", "deviceType": "desktop"}
        ) is False

        # Missing or malformed device descriptors must NEVER be trusted
        assert await DeviceService.resolve_gate_device_trust(session, ORG_A, USR_OWNER, None) is False
        assert await DeviceService.resolve_gate_device_trust(
            session, ORG_A, USR_OWNER, {"browser": "Unknown", "os": "Unknown", "deviceType": "desktop"}
        ) is False
        assert await DeviceService.resolve_gate_device_trust(
            session, ORG_A, USR_OWNER, {"browser": "Chrome\x00", "os": "macOS", "deviceType": "desktop"}
        ) is False
        assert await DeviceService.resolve_gate_device_trust(
            session, ORG_A, USR_OWNER, {"browser": "x" * 200, "os": "macOS", "deviceType": "desktop"}
        ) is False


# =============================================================================
# M1-B: Account Lockout Enforcement & Administrative Unlock
# =============================================================================

@pytest.mark.asyncio
async def test_m1b_failed_login_telemetry_locks_account_and_blocks_gate(m1_db_session):
    viewer_tok = make_jwt(USR_VIEWER, "viewer@alpha.test", ORG_A)
    headers = {"Authorization": f"Bearer {viewer_tok}", "X-Organization-Id": ORG_A}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Spoofed email for another user must be rejected
        spoof_res = await client.post(
            "/api/v1/telemetry/failed-login",
            headers=headers,
            json={"email": "owner@alpha.test", "errorReason": "Invalid password"},
        )
        assert spoof_res.status_code == 403

        # 5 failed login attempts trigger lockout (DEFAULT_MAX_FAILURES = 5)
        for _ in range(5):
            res = await client.post(
                "/api/v1/telemetry/failed-login",
                headers=headers,
                json={"email": "viewer@alpha.test", "errorReason": "Invalid password"},
            )
            assert res.status_code == 201

        # Fresh /api/v1/auth/gate request MUST be blocked with 423 ACCOUNT_LOCKED
        gate_res = await client.post(
            "/api/v1/auth/gate",
            headers=headers,
            json={"email": "viewer@alpha.test"},
        )
        assert gate_res.status_code == 423
        assert gate_res.json()["detail"]["code"] == "ACCOUNT_LOCKED"


@pytest.mark.asyncio
async def test_m1b_expired_lockout_permits_auth_and_admin_unlock_rbac(m1_db_session):
    # Seed an active lockout for USR_VIEWER in ORG_A
    async with m1_db_session() as session:
        session.add(AccountLockoutDB(
            organization_id=ORG_A,
            user_id=USR_VIEWER,
            user_email="viewer@alpha.test",
            failed_attempts=5,
            locked_until=datetime.now(timezone.utc) + timedelta(minutes=10),
        ))
        await session.commit()

    analyst_tok = make_jwt(USR_ANALYST, "analyst@alpha.test", ORG_A)
    analyst_grant = make_grant(USR_ANALYST, "analyst@alpha.test", ORG_A, analyst_tok)
    viewer_tok = make_jwt(USR_VIEWER, "viewer@alpha.test", ORG_A)
    viewer_grant = make_grant(USR_VIEWER, "viewer@alpha.test", ORG_A, viewer_tok)
    admin_tok = make_jwt(USR_ADMIN, "admin@alpha.test", ORG_A)
    admin_grant = make_grant(USR_ADMIN, "admin@alpha.test", ORG_A, admin_tok)
    outsider_tok = make_jwt(USR_OUTSIDER, "outsider@beta.test", ORG_B)
    outsider_grant = make_grant(USR_OUTSIDER, "outsider@beta.test", ORG_B, outsider_tok)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Unauthenticated unlock rejected
        assert (await client.post(f"/api/v1/auth/lockouts/{USR_VIEWER}/unlock")).status_code == 401

        # Analyst & Viewer cannot unlock (403)
        assert (await client.post(
            f"/api/v1/auth/lockouts/{USR_VIEWER}/unlock",
            headers={"Authorization": f"Bearer {analyst_tok}", "X-Organization-Id": ORG_A, "X-Sentinel-Grant": analyst_grant},
        )).status_code == 403
        assert (await client.post(
            f"/api/v1/auth/lockouts/{USR_VIEWER}/unlock",
            headers={"Authorization": f"Bearer {viewer_tok}", "X-Organization-Id": ORG_A, "X-Sentinel-Grant": viewer_grant},
        )).status_code == 403

        # Cross-tenant owner cannot unlock ORG_A member (403/404)
        cross_res = await client.post(
            f"/api/v1/auth/lockouts/{USR_VIEWER}/unlock",
            headers={"Authorization": f"Bearer {outsider_tok}", "X-Organization-Id": ORG_A, "X-Sentinel-Grant": outsider_grant},
        )
        assert cross_res.status_code == 403

        # Admin in ORG_A CAN unlock USR_VIEWER -> 200 + audit log
        unlock_res = await client.post(
            f"/api/v1/auth/lockouts/{USR_VIEWER}/unlock",
            headers={"Authorization": f"Bearer {admin_tok}", "X-Organization-Id": ORG_A, "X-Sentinel-Grant": admin_grant},
        )
        assert unlock_res.status_code == 200
        assert unlock_res.json()["status"] == "unlocked"

        # Now USR_VIEWER can pass /api/v1/auth/gate normally
        gate_after = await client.post(
            "/api/v1/auth/gate",
            headers={"Authorization": f"Bearer {viewer_tok}", "X-Organization-Id": ORG_A},
            json={"email": "viewer@alpha.test"},
        )
        assert gate_after.status_code == 200

    # Verify audit event recorded
    async with m1_db_session() as session:
        logs = (await session.execute(
            select(AuditLogDB).where(AuditLogDB.action == "ADMIN_UNLOCK_ACCOUNT")
        )).scalars().all()
        assert len(logs) == 1
        assert logs[0].actor_id == USR_ADMIN
        assert logs[0].resource_id == USR_VIEWER
        assert logs[0].organization_id == ORG_A

    # Verify expired lockout also permits normal auth automatically
    async with m1_db_session() as session:
        rec = (await session.execute(
            select(AccountLockoutDB).where(AccountLockoutDB.user_id == USR_VIEWER)
        )).scalar_one()
        rec.failed_attempts = 5
        rec.locked_until = datetime.now(timezone.utc) - timedelta(minutes=1)
        await session.commit()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        gate_expired = await client.post(
            "/api/v1/auth/gate",
            headers={"Authorization": f"Bearer {viewer_tok}", "X-Organization-Id": ORG_A},
            json={"email": "viewer@alpha.test"},
        )
        assert gate_expired.status_code == 200


# =============================================================================
# M1-C: API-Level Organization RBAC
# =============================================================================

@pytest.mark.asyncio
async def test_m1c_rbac_role_matrix_and_context_switching(m1_db_session):
    owner_a_tok = make_jwt(USR_OWNER, "owner@alpha.test", ORG_A, extra={"org_role": "owner"})
    owner_a_grant = make_grant(USR_OWNER, "owner@alpha.test", ORG_A, owner_a_tok)
    owner_b_grant = make_grant(USR_OWNER, "owner@alpha.test", ORG_B, owner_a_tok)

    admin_tok = make_jwt(USR_ADMIN, "admin@alpha.test", ORG_A)
    admin_grant = make_grant(USR_ADMIN, "admin@alpha.test", ORG_A, admin_tok)

    analyst_tok = make_jwt(USR_ANALYST, "analyst@alpha.test", ORG_A)
    analyst_grant = make_grant(USR_ANALYST, "analyst@alpha.test", ORG_A, analyst_tok)

    # Viewer tries role escalation via JWT extra claim -> must still be rejected based on DB role!
    viewer_tok = make_jwt(USR_VIEWER, "viewer@alpha.test", ORG_A, extra={"org_role": "owner"})
    viewer_grant = make_grant(USR_VIEWER, "viewer@alpha.test", ORG_A, viewer_tok)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Viewer: can read policies/alerts, denied on all mutating endpoints
        assert (await client.get(
            "/api/v1/policies",
            headers={"Authorization": f"Bearer {viewer_tok}", "X-Organization-Id": ORG_A, "X-Sentinel-Grant": viewer_grant},
        )).status_code == 200
        assert (await client.post(
            "/api/v1/policies",
            headers={"Authorization": f"Bearer {viewer_tok}", "X-Organization-Id": ORG_A, "X-Sentinel-Grant": viewer_grant},
            json={"name": "Viewer Escalation", "enforcementMode": "ENFORCE", "configuration": {}},
        )).status_code == 403
        assert (await client.post(
            "/api/v1/apps",
            headers={"Authorization": f"Bearer {viewer_tok}", "X-Organization-Id": ORG_A, "X-Sentinel-Grant": viewer_grant},
            json={"name": "Rogue App", "appType": "web_app", "allowedCallbackUrls": ["https://a.test/cb"]},
        )).status_code == 403
        assert (await client.post(
            "/api/v1/alerts/alert-a-1/resolve",
            headers={"Authorization": f"Bearer {viewer_tok}", "X-Organization-Id": ORG_A, "X-Sentinel-Grant": viewer_grant},
        )).status_code == 403
        assert (await client.post(
            "/api/v1/devices/dev-rec-a-1/revoke",
            headers={"Authorization": f"Bearer {viewer_tok}", "X-Organization-Id": ORG_A, "X-Sentinel-Grant": viewer_grant},
        )).status_code == 403

        # Analyst: can triage alerts, denied on policy/app/device mutations
        assert (await client.post(
            "/api/v1/alerts/alert-a-1/assign",
            headers={"Authorization": f"Bearer {analyst_tok}", "X-Organization-Id": ORG_A, "X-Sentinel-Grant": analyst_grant},
            json={"assignedTo": USR_ANALYST},
        )).status_code == 200
        assert (await client.post(
            "/api/v1/policies",
            headers={"Authorization": f"Bearer {analyst_tok}", "X-Organization-Id": ORG_A, "X-Sentinel-Grant": analyst_grant},
            json={"name": "Analyst Policy", "enforcementMode": "ENFORCE", "configuration": {}},
        )).status_code == 403

        # Admin: can create policy and register app
        pol_res = await client.post(
            "/api/v1/policies",
            headers={"Authorization": f"Bearer {admin_tok}", "X-Organization-Id": ORG_A, "X-Sentinel-Grant": admin_grant},
            json={"name": "Admin Policy", "enforcementMode": "ENFORCE", "configuration": {}},
        )
        assert pol_res.status_code == 201
        app_res = await client.post(
            "/api/v1/apps",
            headers={"Authorization": f"Bearer {admin_tok}", "X-Organization-Id": ORG_A, "X-Sentinel-Grant": admin_grant},
            json={"name": "Admin Portal", "appType": "web_app", "allowedCallbackUrls": ["https://portal.test/cb"]},
        )
        assert app_res.status_code == 200

        # Organization context switching: USR_OWNER is 'owner' in ORG_A (allowed), 'viewer' in ORG_B (403)
        assert (await client.post(
            "/api/v1/policies",
            headers={"Authorization": f"Bearer {owner_a_tok}", "X-Organization-Id": ORG_A, "X-Sentinel-Grant": owner_a_grant},
            json={"name": "Owner A Policy", "enforcementMode": "ENFORCE", "configuration": {}},
        )).status_code == 201
        assert (await client.post(
            "/api/v1/policies",
            headers={"Authorization": f"Bearer {owner_a_tok}", "X-Organization-Id": ORG_B, "X-Sentinel-Grant": owner_b_grant},
            json={"name": "Owner B Viewer Blocked", "enforcementMode": "ENFORCE", "configuration": {}},
        )).status_code == 403

        # Membership removal immediately revokes access
        async with m1_db_session() as session:
            from app.repositories.organization_repository import OrganizationRepository
            await OrganizationRepository.remove_member(session, ORG_A, USR_ADMIN)
            await session.commit()

        assert (await client.post(
            "/api/v1/policies",
            headers={"Authorization": f"Bearer {admin_tok}", "X-Organization-Id": ORG_A, "X-Sentinel-Grant": admin_grant},
            json={"name": "Removed Admin", "enforcementMode": "ENFORCE", "configuration": {}},
        )).status_code == 403
