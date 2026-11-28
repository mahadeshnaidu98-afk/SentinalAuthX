"""
Adversarial Security Test Suite for Backend RLS Bypass & Multi-Tenant Isolation.

Verifies that when PostgreSQL RLS is bypassed by privileged backend connections (e.g. 'postgres'),
the FastAPI application layer, authorization dependencies, and repositories strictly enforce:
  1. Organization Alpha cannot read Organization Beta's events.
  2. Organization Alpha cannot read Organization Beta's risk assessments.
  3. A user cannot spoof or change X-Organization-Id in API requests to access another tenant (HTTP 403).
  4. A user cannot insert records into another organization (HTTP 403).
  5. A user cannot delete or mutate another organization's records.
  6. An unauthenticated request cannot access protected endpoints in production (HTTP 401).
  7. A user removed from an organization immediately loses access on the very next request (HTTP 403).
  8. Dashboard metrics are strictly tenant-scoped and never aggregate cross-tenant counts.
  9. Cross-tenant identifiers (e.g. querying another tenant's user_email) return zero records.
"""

import time
from datetime import datetime, timezone, timedelta
import pytest
import pytest_asyncio
import jwt
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.pool import StaticPool
from sqlalchemy import select

from app.main import app
from app.db.base import Base
from app.db.models import OrganizationDB, OrganizationMemberDB, LoginEventDB, RiskAssessmentDB
from app.db.session import get_db
from app.repositories.organization_repository import OrganizationRepository
from app.repositories.login_event_repository import LoginEventRepository
from app.repositories.risk_assessment_repository import RiskAssessmentRepository
from app.services.persistence_service import persistence_service
from app.auth import DEFAULT_DEV_JWT_SECRET


TEST_DB_URL = "sqlite+aiosqlite:///:memory:"


def make_test_jwt(sub: str, email: str, org_id: str = None) -> str:
    """Creates a valid HMAC-signed test JWT."""
    payload = {
        "sub": sub,
        "email": email,
        "role": "authenticated",
        "aud": "authenticated",
        "exp": int(time.time()) + 3600,
        "iat": int(time.time()),
    }
    if org_id:
        payload["organization_id"] = org_id
    return jwt.encode(payload, DEFAULT_DEV_JWT_SECRET, algorithm="HS256")


@pytest_asyncio.fixture
async def sec_test_engine():
    """Sets up an in-memory async SQLite engine with all tables created."""
    engine = create_async_engine(
        TEST_DB_URL,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        echo=False,
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    yield engine

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest_asyncio.fixture
async def seeded_sec_db(sec_test_engine):
    """
    Seeds a two-tenant environment:
      - Org Alpha:
          * Member: Alice (usr_alice, alice@alpha.com)
          * Events: 2 login events + risk assessments (1 FLAGGED, 1 SUCCESS)
      - Org Beta:
          * Member: Bob (usr_bob, bob@beta.com)
          * Events: 5 login events + risk assessments (2 BLOCKED, 3 SUCCESS)
    """
    session_factory = async_sessionmaker(bind=sec_test_engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        # 1. Create Organizations
        org_a = OrganizationDB(id="org_alpha_uuid", name="Organization Alpha")
        org_b = OrganizationDB(id="org_beta_uuid", name="Organization Beta")
        session.add_all([org_a, org_b])

        # 2. Add Members
        mem_a = OrganizationMemberDB(id="mem_alice_id", organization_id="org_alpha_uuid", user_id="usr_alice", role="analyst")
        mem_b = OrganizationMemberDB(id="mem_bob_id", organization_id="org_beta_uuid", user_id="usr_bob", role="analyst")
        session.add_all([mem_a, mem_b])
        await session.commit()

        # 3. Seed Org Alpha Events
        evt_a1, rsk_a1 = await persistence_service.record_login_telemetry(
            db=session,
            user_email="alice@alpha.com",
            user_id="usr_alice",
            ip_address="10.10.1.1",
            device={"browser": "Firefox"},
            location={"city": "Seoul", "country": "KR"},
            status="SUCCESS",
            risk_score=15,
            severity="low",
            recommended_action="ALLOW",
            triggered_factors=[],
            triggered_reasons=[],
            explanation="Nominal Alice login",
            organization_id="org_alpha_uuid",
            custom_event_id="EVT-ALPHA-01",
        )
        evt_a2, rsk_a2 = await persistence_service.record_login_telemetry(
            db=session,
            user_email="alice@alpha.com",
            user_id="usr_alice",
            ip_address="10.10.1.2",
            device={"browser": "Firefox"},
            location={"city": "Seoul", "country": "KR"},
            status="FLAGGED",
            risk_score=60,
            severity="medium",
            recommended_action="STEP_UP_CHALLENGE",
            triggered_factors=[],
            triggered_reasons=[],
            explanation="Unusual time Alice login",
            organization_id="org_alpha_uuid",
            custom_event_id="EVT-ALPHA-02",
        )

        # 4. Seed Org Beta Events (5 events)
        for i in range(5):
            await persistence_service.record_login_telemetry(
                db=session,
                user_email="bob@beta.com",
                user_id="usr_bob",
                ip_address=f"10.20.1.{i+1}",
                device={"browser": "Chrome"},
                location={"city": "Tokyo", "country": "JP"},
                status="BLOCKED" if i < 2 else "SUCCESS",
                risk_score=90 if i < 2 else 10,
                severity="critical" if i < 2 else "low",
                recommended_action="BLOCK" if i < 2 else "ALLOW",
                triggered_factors=[],
                triggered_reasons=[],
                explanation=f"Bob event {i+1}",
                organization_id="org_beta_uuid",
                custom_event_id=f"EVT-BETA-0{i+1}",
            )

        await session.commit()

    return session_factory


# ============================================================================
# Adversarial Test Cases
# ============================================================================

def test_org_alpha_user_cannot_read_org_beta_events(sec_test_engine, seeded_sec_db):
    """
    SCENARIO 1: Alice (Org Alpha) requests /api/v1/risk/events.
    Verifies she receives ONLY Org Alpha events, and zero Org Beta events.
    """
    async def override_get_db():
        async with seeded_sec_db() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    try:
        alice_token = make_test_jwt(sub="usr_alice", email="alice@alpha.com", org_id="org_alpha_uuid")
        res = client.get("/api/v1/risk/events", headers={"Authorization": f"Bearer {alice_token}"})
        assert res.status_code == 200
        items = res.json()["items"]

        # Alice must see exactly the 2 Org Alpha events
        assert len(items) == 2
        assert all(e["id"].startswith("EVT-ALPHA") for e in items)
        # Verify no Beta event leaked
        assert not any("BETA" in e["id"] for e in items)
        assert not any(e["userEmail"] == "bob@beta.com" for e in items)
    finally:
        app.dependency_overrides.clear()


def test_org_alpha_user_cannot_read_org_beta_risk_assessments(sec_test_engine, seeded_sec_db):
    """
    SCENARIO 2: Verifies risk assessment evaluations are strictly filtered by tenant.
    Alice cannot view risk scores or explanations belonging to Org Beta.
    """
    async def override_get_db():
        async with seeded_sec_db() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    try:
        alice_token = make_test_jwt(sub="usr_alice", email="alice@alpha.com")
        res = client.get("/api/v1/risk/events", headers={"Authorization": f"Bearer {alice_token}"})
        assert res.status_code == 200
        items = res.json()["items"]

        # Org Beta has critical 90-score events; Alice must see only her 15 and 60 score events
        scores = [e["riskScore"] for e in items]
        assert set(scores) == {15, 60}
        assert 90 not in scores
    finally:
        app.dependency_overrides.clear()


def test_user_cannot_spoof_organization_header(sec_test_engine, seeded_sec_db):
    """
    SCENARIO 3: Alice (Org Alpha) sends an API request with X-Organization-Id: org_beta_uuid.
    Verifies that the server does not trust client input and rejects with HTTP 403 Forbidden.
    """
    async def override_get_db():
        async with seeded_sec_db() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    try:
        alice_token = make_test_jwt(sub="usr_alice", email="alice@alpha.com")
        # Adversarial attack: Alice sets X-Organization-Id to Org Beta
        res = client.get(
            "/api/v1/risk/events",
            headers={
                "Authorization": f"Bearer {alice_token}",
                "X-Organization-Id": "org_beta_uuid",
            },
        )
        assert res.status_code == 403
        assert "tenant_access_denied" in str(res.json()).lower() or "forbidden" in str(res.json()).lower()
    finally:
        app.dependency_overrides.clear()


def test_user_cannot_insert_records_into_another_organization(sec_test_engine, seeded_sec_db):
    """
    SCENARIO 4: Alice attempts to record login telemetry under Org Beta using X-Organization-Id.
    Verifies that insertion is blocked with HTTP 403 Forbidden.
    """
    async def override_get_db():
        async with seeded_sec_db() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    try:
        alice_token = make_test_jwt(sub="usr_alice", email="alice@alpha.com")
        res = client.post(
            "/api/v1/telemetry/login",
            json={"email": "alice@alpha.com", "isSimulation": False},
            headers={
                "Authorization": f"Bearer {alice_token}",
                "X-Organization-Id": "org_beta_uuid",
            },
        )
        assert res.status_code == 403
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_user_cannot_delete_or_mutate_another_org_records(sec_test_engine, seeded_sec_db):
    """
    SCENARIO 5: Verifies that OrganizationRepository membership deletion only affects the specified tenant
    and audit log records reject tampering.
    """
    async with seeded_sec_db() as session:
        # Attempt to remove Bob using Alice's org_id
        removed = await OrganizationRepository.remove_member(
            db=session,
            organization_id="org_alpha_uuid",
            user_id="usr_bob",
        )
        assert removed is False  # Bob was NOT in Org Alpha, operation had 0 effect

        # Bob must still be an active member in Org Beta
        is_bob_active = await OrganizationRepository.is_user_in_organization(
            db=session,
            user_id="usr_bob",
            organization_id="org_beta_uuid",
        )
        assert is_bob_active is True


def test_unauthenticated_request_rejected_in_production(monkeypatch, sec_test_engine, seeded_sec_db):
    """
    SCENARIO 6: In production mode (APP_ENV=production), unauthenticated requests
    to protected endpoints are strictly rejected with HTTP 401 Unauthorized.
    """
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SUPABASE_JWT_SECRET", DEFAULT_DEV_JWT_SECRET)

    async def override_get_db():
        async with seeded_sec_db() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    try:
        res = client.get("/api/v1/risk/events")
        assert res.status_code == 401
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_removed_user_immediately_loses_access(sec_test_engine, seeded_sec_db):
    """
    SCENARIO 7: Alice initially has access. Her membership is deleted from organization_members.
    Her very next request with the exact same valid JWT must be rejected with HTTP 403 Forbidden.
    """
    async def override_get_db():
        async with seeded_sec_db() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    try:
        alice_token = make_test_jwt(sub="usr_alice", email="alice@alpha.com")

        # Step 1: Alice has access initially
        res1 = client.get("/api/v1/risk/events", headers={"Authorization": f"Bearer {alice_token}"})
        assert res1.status_code == 200

        # Step 2: Revoke Alice's membership in the database
        async with seeded_sec_db() as session:
            removed = await OrganizationRepository.remove_member(
                db=session,
                organization_id="org_alpha_uuid",
                user_id="usr_alice",
            )
            assert removed is True
            await session.commit()

        # Step 3: Alice makes the very next request with the same unexpired token
        res2 = client.get("/api/v1/risk/events", headers={"Authorization": f"Bearer {alice_token}"})
        assert res2.status_code == 403
        assert "forbidden" in str(res2.json()).lower() or "tenant_access_denied" in str(res2.json()).lower()
    finally:
        app.dependency_overrides.clear()


def test_dashboard_metrics_are_strictly_tenant_scoped(sec_test_engine, seeded_sec_db):
    """
    SCENARIO 8: Alice queries /api/v1/activity/metrics.
    Org Alpha has 2 events. Org Beta has 5 events.
    Verifies totalLogins is 2 (strictly Org Alpha), not 7.
    """
    async def override_get_db():
        async with seeded_sec_db() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    try:
        alice_token = make_test_jwt(sub="usr_alice", email="alice@alpha.com")
        res = client.get("/api/v1/activity/metrics", headers={"Authorization": f"Bearer {alice_token}"})
        assert res.status_code == 200
        metrics = res.json()

        assert metrics["totalLogins"] == 2
        # Org Beta had 2 blocked logins; Org Alpha had 0 blocked logins
        assert metrics["blockedLogins"] == 0
    finally:
        app.dependency_overrides.clear()


def test_cross_tenant_identifier_access_prevention(sec_test_engine, seeded_sec_db):
    """
    SCENARIO 9: Alice (Org Alpha) attempts to query events by passing Bob's email (?user_email=bob@beta.com).
    Verifies that zero records are returned because queries enforce BOTH organization_id and email filter.
    """
    async def override_get_db():
        async with seeded_sec_db() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    try:
        alice_token = make_test_jwt(sub="usr_alice", email="alice@alpha.com")
        res = client.get(
            "/api/v1/risk/events?user_email=bob@beta.com",
            headers={"Authorization": f"Bearer {alice_token}"},
        )
        assert res.status_code == 200
        items = res.json()["items"]
        assert len(items) == 0  # Zero leakage
    finally:
        app.dependency_overrides.clear()
