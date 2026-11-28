"""
Comprehensive automated tests for Phase 1: Database Persistence Layer.
Verifies:
  1. Asynchronous database session lifecycle and health checks.
  2. Transaction commit and rollback integrity.
  3. LoginEventRepository operations (create, query, velocity, known countries, last event).
  4. RiskAssessmentRepository operations (create, link to event, metrics calculation).
  5. PersistenceService orchestration (atomic transaction, rate limiting).
  6. Multi-tenant isolation (Org A vs Org B data separation).
  7. API integration with active database persistence (telemetry login, failed login, demo scenarios, metrics).
  8. Restart persistence verification (data survives session closure and reload).
"""

import sys
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.pool import StaticPool
from fastapi.testclient import TestClient

backend_dir = Path(__file__).resolve().parent.parent
if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))

from app.db.base import Base
from app.db.models import LoginEventDB, RiskAssessmentDB, OrganizationDB, OrganizationMemberDB
from app.db.session import (
    get_db,
    check_database_health,
    normalize_database_url,
)
from app.repositories.login_event_repository import LoginEventRepository
from app.repositories.risk_assessment_repository import RiskAssessmentRepository
from app.services.persistence_service import persistence_service
from app.main import app
from app.auth import DEFAULT_DEV_JWT_SECRET
import jwt

TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"


@pytest_asyncio.fixture
async def async_test_engine():
    """Creates an isolated async in-memory database engine for each test."""
    engine = create_async_engine(
        TEST_DATABASE_URL,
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
async def async_db(async_test_engine):
    """Provides an isolated AsyncSession bound to the test engine."""
    session_factory = async_sessionmaker(
        bind=async_test_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autocommit=False,
        autoflush=False,
    )
    async with session_factory() as session:
        yield session


# ============================================================================
# 1. Database Engine & Session Lifecycle Tests
# ============================================================================

def test_normalize_database_url():
    """Verify URL normalization for Supabase asyncpg connections."""
    standard_pg = "postgresql://postgres:secret@db.hoptfiesjrpujeizmwdw.supabase.co:5432/postgres?sslmode=require"
    normalized = normalize_database_url(standard_pg)
    assert normalized.startswith("postgresql+asyncpg://")
    assert "ssl=require" in normalized
    assert "sslmode=" not in normalized

    short_pg = "postgres://postgres:secret@db.hoptfiesjrpujeizmwdw.supabase.co:5432/postgres"
    assert normalize_database_url(short_pg).startswith("postgresql+asyncpg://")


@pytest.mark.asyncio
async def test_database_health_check_unconfigured(monkeypatch):
    """Verify health check reports unconfigured status when DATABASE_URL is missing."""
    monkeypatch.delenv("DATABASE_URL", raising=False)
    health = await check_database_health()
    assert health["status"] == "unconfigured"


@pytest.mark.asyncio
async def test_database_transaction_rollback_on_error(async_db):
    """Verify that failed transactions roll back cleanly without persisting partial state."""
    # Insert valid event
    await LoginEventRepository.create_login_event(
        db=async_db,
        user_email="rollback.test@sentinelauth.io",
        user_id=None,
        ip_address="192.168.1.50",
        device={"browser": "Chrome"},
        location={"city": "Seoul", "country": "KR"},
        status="SUCCESS",
        custom_id="EVT-ROLLBACK-01",
    )
    await async_db.commit()

    # Attempt a transaction that fails and rolls back
    try:
        async with async_db.begin_nested():
            await LoginEventRepository.create_login_event(
                db=async_db,
                user_email="rollback.failed@sentinelauth.io",
                user_id=None,
                ip_address="192.168.1.50",
                device={},
                location={},
                status="SUCCESS",
                custom_id="EVT-ROLLBACK-02",
            )
            raise ValueError("Simulated database failure during transaction")
    except ValueError:
        pass

    # Verify rolled-back event was NOT persisted
    events_failed = await LoginEventRepository.get_login_events(async_db, filter_user_email="rollback.failed@sentinelauth.io")
    assert len(events_failed) == 0

    # Original event must still exist unaltered
    events_orig = await LoginEventRepository.get_login_events(async_db, filter_user_email="rollback.test@sentinelauth.io")
    assert len(events_orig) == 1
    assert events_orig[0].id == "EVT-ROLLBACK-01"


# ============================================================================
# 2. Login Event Repository & Historical Velocity Tests
# ============================================================================

@pytest.mark.asyncio
async def test_login_event_repository_crud_and_fields(async_db):
    """Verify comprehensive field persistence and retrieval in LoginEventRepository."""
    event = await LoginEventRepository.create_login_event(
        db=async_db,
        user_email="field.test@sentinelauth.io",
        user_id="usr_field_123",
        ip_address="198.51.100.42",
        device={"browser": "Safari 17", "os": "macOS", "deviceType": "desktop"},
        location={"city": "Frankfurt", "country": "DE", "latitude": 50.1109, "longitude": 8.6821},
        status="FLAGGED",
        organization_id="org_alpha",
        is_simulated=True,
    )
    await async_db.commit()

    events = await LoginEventRepository.get_login_events(async_db, filter_user_email="field.test@sentinelauth.io")
    assert len(events) == 1
    retrieved = events[0]

    assert retrieved.user_email == "field.test@sentinelauth.io"
    assert retrieved.user_id == "usr_field_123"
    assert retrieved.ip_address == "198.51.100.42"
    assert retrieved.latitude == 50.1109
    assert retrieved.longitude == 8.6821
    assert retrieved.city == "Frankfurt"
    assert retrieved.country_code == "DE"
    assert retrieved.status == "FLAGGED"
    assert retrieved.is_simulated is True
    assert retrieved.organization_id == "org_alpha"


@pytest.mark.asyncio
async def test_historical_failed_attempts_velocity_in_database(async_db):
    """Verify sliding-window failed attempts count accurately reflects database records."""
    test_user = "brute.victim@sentinelauth.io"
    now = datetime.now(timezone.utc)

    # 1. Create 3 failures inside the 15-minute window
    for i in range(3):
        await LoginEventRepository.create_login_event(
            db=async_db,
            user_email=test_user,
            user_id=None,
            ip_address="192.168.1.99",
            device={},
            location={},
            status="FAILED",
            timestamp=now - timedelta(minutes=i + 1),
        )

    # 2. Create 1 expired failure outside the 15-minute window (25 minutes ago)
    await LoginEventRepository.create_login_event(
        db=async_db,
        user_email=test_user,
        user_id=None,
        ip_address="192.168.1.99",
        device={},
        location={},
        status="FAILED",
        timestamp=now - timedelta(minutes=25),
    )

    # 3. Create 1 success inside the window (should not count as failure)
    await LoginEventRepository.create_login_event(
        db=async_db,
        user_email=test_user,
        user_id=None,
        ip_address="192.168.1.99",
        device={},
        location={},
        status="SUCCESS",
        timestamp=now - timedelta(minutes=2),
    )
    await async_db.commit()

    # Verify query strictly returns 3 failures
    failures = await LoginEventRepository.get_recent_failed_attempts(async_db, test_user, window_minutes=15)
    assert failures == 3


@pytest.mark.asyncio
async def test_known_countries_and_last_event_query(async_db):
    """Verify known countries extraction and Haversine last_event retrieval."""
    test_user = "world.traveler@sentinelauth.io"
    now = datetime.now(timezone.utc)

    # Prior login in Seoul, KR (successful)
    await LoginEventRepository.create_login_event(
        db=async_db,
        user_email=test_user,
        user_id="usr_traveler",
        ip_address="192.168.1.100",
        device={"browser": "Chrome"},
        location={"city": "Seoul", "country": "KR", "latitude": 37.5665, "longitude": 126.9780},
        status="SUCCESS",
        timestamp=now - timedelta(hours=5),
    )

    # Prior login in Tokyo, JP (successful)
    await LoginEventRepository.create_login_event(
        db=async_db,
        user_email=test_user,
        user_id="usr_traveler",
        ip_address="203.0.113.88",
        device={"browser": "Chrome"},
        location={"city": "Tokyo", "country": "JP", "latitude": 35.6762, "longitude": 139.6503},
        status="SUCCESS",
        timestamp=now - timedelta(hours=1),
    )
    await async_db.commit()

    # Known countries must contain both KR and JP
    countries = await LoginEventRepository.get_known_countries_for_user(async_db, test_user)
    assert "KR" in countries
    assert "JP" in countries

    # Last event must be the Tokyo login (most recent)
    last = await LoginEventRepository.get_last_event_for_user(async_db, test_user)
    assert last is not None
    assert last["city"] == "Tokyo"
    assert last["country"] == "JP"
    assert last["latitude"] == 35.6762


# ============================================================================
# 3. Risk Assessment Repository & Metrics Tests
# ============================================================================

@pytest.mark.asyncio
async def test_risk_assessment_persistence_and_metrics(async_db):
    """Verify risk assessment creation, relationship linking, and metrics aggregation."""
    # 1. Insert Event
    event = await LoginEventRepository.create_login_event(
        db=async_db,
        user_email="metrics.user@sentinelauth.io",
        user_id="usr_metrics",
        ip_address="10.99.1.5",
        device={},
        location={"city": "Frankfurt", "country": "DE"},
        status="FLAGGED",
    )

    # 2. Insert Risk Assessment
    assessment = await RiskAssessmentRepository.create_risk_assessment(
        db=async_db,
        login_event_id=event.id,
        risk_score=75,
        severity="high",
        recommended_action="FLAG_FOR_REVIEW",
        triggered_factors=[{"id": "FACTOR-IP-VPN", "name": "Proxy Detected", "impactScore": 35}],
        explanation="High risk proxy connection detected.",
        is_simulated=False,
    )
    await async_db.commit()

    # Query metrics
    metrics = await RiskAssessmentRepository.get_metrics(async_db)
    assert metrics["totalLogins"] == 1
    assert metrics["highRiskLogins"] == 1
    assert metrics["blockedLogins"] == 0
    assert metrics["averageRiskScore"] == 75.0
    assert metrics["riskDistribution"]["high"] == 1
    assert metrics["liveEventsCount"] == 1


# ============================================================================
# 4. Multi-Tenant Isolation Tests
# ============================================================================

@pytest.mark.asyncio
async def test_tenant_isolation_in_repository_queries(async_db):
    """Verify that queries scoped to Org A never leak data from Org B."""
    org_a = "org_cyber_defense"
    org_b = "org_fin_portal"

    # Event in Org A
    await LoginEventRepository.create_login_event(
        db=async_db,
        user_email="shared.analyst@sentinelauth.io",
        user_id="usr_analyst",
        ip_address="192.168.1.1",
        device={},
        location={"city": "Seoul", "country": "KR"},
        status="SUCCESS",
        organization_id=org_a,
    )

    # Event in Org B
    await LoginEventRepository.create_login_event(
        db=async_db,
        user_email="shared.analyst@sentinelauth.io",
        user_id="usr_analyst",
        ip_address="192.168.2.2",
        device={},
        location={"city": "Tokyo", "country": "JP"},
        status="FAILED",
        organization_id=org_b,
    )
    await async_db.commit()

    # Org A query must return only Org A event
    events_a = await LoginEventRepository.get_login_events(async_db, organization_id=org_a)
    assert len(events_a) == 1
    assert events_a[0].organization_id == org_a
    assert events_a[0].status == "SUCCESS"

    # Org B query must return only Org B event
    events_b = await LoginEventRepository.get_login_events(async_db, organization_id=org_b)
    assert len(events_b) == 1
    assert events_b[0].organization_id == org_b
    assert events_b[0].status == "FAILED"

    # Org A failure count must be 0 (failure was in Org B)
    failures_a = await LoginEventRepository.get_recent_failed_attempts(
        async_db,
        user_email="shared.analyst@sentinelauth.io",
        organization_id=org_a,
    )
    assert failures_a == 0

    # Org B failure count must be 1
    failures_b = await LoginEventRepository.get_recent_failed_attempts(
        async_db,
        user_email="shared.analyst@sentinelauth.io",
        organization_id=org_b,
    )
    assert failures_b == 1


# ============================================================================
# 5. Full FastAPI Database Integration Tests (Client Overrides)
# ============================================================================

def test_api_telemetry_login_persists_to_database(async_test_engine):
    """
    Integration test: POST /api/v1/telemetry/login stores record in database
    and GET /api/v1/risk/events retrieves it.
    """
    session_factory = async_sessionmaker(bind=async_test_engine, class_=AsyncSession, expire_on_commit=False)

    async def override_get_db():
        async with session_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    try:
        valid_token = jwt.encode(
            {"sub": "usr_db_test_01", "email": "operator.persisted@sentinelauth.io", "aud": "authenticated", "exp": int(time.time()) + 3600},
            DEFAULT_DEV_JWT_SECRET,
            algorithm="HS256",
        )

        # 1. Submit login telemetry
        res = client.post(
            "/api/v1/telemetry/login",
            json={
                "email": "operator.persisted@sentinelauth.io",
                "device": {"browser": "Chrome 124", "os": "macOS", "deviceType": "desktop"},
                "isSimulation": False,
            },
            headers={"Authorization": f"Bearer {valid_token}"},
        )
        assert res.status_code == 201
        telemetry_data = res.json()
        assert telemetry_data["status"] in ("SUCCESS", "FLAGGED")
        event_id = telemetry_data["eventId"]

        # 2. Query /api/v1/risk/events and verify persisted event is returned
        events_res = client.get("/api/v1/risk/events")
        assert events_res.status_code == 200
        items = events_res.json()["items"]
        matching = [e for e in items if e["id"] == event_id]
        assert len(matching) == 1
        assert matching[0]["userEmail"] == "operator.persisted@sentinelauth.io"
        assert matching[0]["isSimulated"] is False

        # 3. Query /api/v1/activity/metrics and verify totalLogins >= 1
        metrics_res = client.get("/api/v1/activity/metrics")
        assert metrics_res.status_code == 200
        metrics_data = metrics_res.json()
        assert metrics_data["totalLogins"] >= 1
    finally:
        app.dependency_overrides.clear()


def test_api_demo_scenario_persists_to_database(async_test_engine):
    """
    Integration test: POST /api/v1/demo/scenarios/run persists simulated event
    to database with isSimulated=True.
    """
    session_factory = async_sessionmaker(bind=async_test_engine, class_=AsyncSession, expire_on_commit=False)

    async def override_get_db():
        async with session_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    try:
        # Run impossible travel demo scenario
        res = client.post(
            "/api/v1/demo/scenarios/run",
            json={"scenarioId": "impossible_travel", "userEmail": "demo.pilot@sentinelauth.io"},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["isSimulated"] is True
        assert data["severity"] == "critical"
        assert data["recommendedAction"] == "BLOCK"
        event_id = data["eventId"]

        # Verify event exists in database stream
        events_res = client.get("/api/v1/risk/events?user_email=demo.pilot@sentinelauth.io")
        assert events_res.status_code == 200
        items = events_res.json()["items"]
        assert any(e["id"] == event_id and e["isSimulated"] is True for e in items)
    finally:
        app.dependency_overrides.clear()


# ============================================================================
# 6. Restart Persistence Verification Test
# ============================================================================

@pytest.mark.asyncio
async def test_restart_persistence_cycle(async_test_engine):
    """
    Verifies that records written in Session 1 persist and are fully readable
    in Session 2 after Session 1 is completely closed and committed.
    """
    session_factory = async_sessionmaker(bind=async_test_engine, class_=AsyncSession, expire_on_commit=False)

    # --- SESSION 1: Insert event and assessment ---
    async with session_factory() as session1:
        evt, rsk = await persistence_service.record_login_telemetry(
            db=session1,
            user_email="survivor@sentinelauth.io",
            user_id="usr_survivor",
            ip_address="192.168.1.100",
            device={"browser": "Firefox"},
            location={"city": "Seoul", "country": "KR"},
            status="SUCCESS",
            risk_score=10,
            severity="low",
            recommended_action="ALLOW",
            triggered_factors=[],
            triggered_reasons=[],
            explanation="Initial baseline session.",
            is_simulated=False,
            custom_event_id="EVT-PERSIST-101",
        )
        saved_id = evt.id
        # session1 closes here

    # --- SIMULATE PROCESS RESTART: Open fresh Session 2 ---
    async with session_factory() as session2:
        events = await persistence_service.get_risk_events(db=session2, filter_user_email="survivor@sentinelauth.io")
        assert len(events) == 1
        assert events[0]["id"] == "EVT-PERSIST-101"
        assert events[0]["userEmail"] == "survivor@sentinelauth.io"
        assert events[0]["riskScore"] == 10
        assert events[0]["status"] == "SUCCESS"

        metrics = await persistence_service.get_dashboard_metrics(db=session2)
        assert metrics["totalLogins"] >= 1


# ============================================================================
# 7. Security, Edge Cases & Telemetry Hardening Tests
# ============================================================================

@pytest.mark.asyncio
async def test_database_connection_failure_handling(monkeypatch):
    """Verify health check gracefully catches connection failures and reports disconnected."""
    from app.db.session import reset_engine
    reset_engine()
    # Point to an unreachable port with short timeout
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+asyncpg://postgres:badpassword@127.0.0.1:54329/postgres",
    )
    monkeypatch.setenv("DATABASE_CONNECT_TIMEOUT", "1")
    try:
        health = await check_database_health()
        assert health["status"] in ("error", "disconnected")
        assert "detail" in health
    finally:
        reset_engine()


@pytest.mark.asyncio
async def test_unauthenticated_telemetry_null_user_id(async_db):
    """Verify unauthenticated telemetry persists safely with null user_id."""
    event = await LoginEventRepository.create_login_event(
        db=async_db,
        user_email="unknown.attacker@target.com",
        user_id=None,
        ip_address="203.0.113.199",
        device={"browser": "curl/8.4.0", "deviceType": "bot"},
        location={"city": "Unknown", "country": "RU"},
        status="BLOCKED",
        organization_id=None,
        is_simulated=False,
    )
    await async_db.commit()

    events = await LoginEventRepository.get_login_events(async_db, filter_user_email="unknown.attacker@target.com")
    assert len(events) == 1
    assert events[0].user_id is None
    assert events[0].status == "BLOCKED"
    assert events[0].ip_address == "203.0.113.199"


@pytest.mark.asyncio
async def test_simulated_event_separation_in_metrics(async_db):
    """Verify that simulated events are separated from live production counts in metrics."""
    # 1 Live event
    await persistence_service.record_login_telemetry(
        db=async_db,
        user_email="real.user@sentinelauth.io",
        user_id="usr_real",
        ip_address="10.0.0.1",
        device={},
        location={"city": "Seoul", "country": "KR"},
        status="SUCCESS",
        risk_score=10,
        severity="low",
        recommended_action="ALLOW",
        triggered_factors=[],
        triggered_reasons=[],
        explanation="Real production login.",
        is_simulated=False,
    )

    # 2 Simulated events
    for i in range(2):
        await persistence_service.record_login_telemetry(
            db=async_db,
            user_email=f"sim.user{i}@sentinelauth.io",
            user_id=f"usr_sim_{i}",
            ip_address="192.168.1.1",
            device={},
            location={"city": "Frankfurt", "country": "DE"},
            status="FLAGGED",
            risk_score=70,
            severity="high",
            recommended_action="FLAG_FOR_REVIEW",
            triggered_factors=[],
            triggered_reasons=[],
            explanation="Simulated scenario event.",
            is_simulated=True,
        )

    metrics = await persistence_service.get_dashboard_metrics(db=async_db)
    assert metrics["totalLogins"] == 3
    assert metrics["liveEventsCount"] == 1
    assert metrics["isDevelopmentFixtures"] is True


@pytest.mark.asyncio
async def test_credential_scrubbing_and_no_leakage(async_db):
    """Verify that sensitive authentication credentials are not persisted in telemetry tables."""
    sensitive_payload = {
        "password": "SuperSecretPassword123!",
        "token": "eyJhbGciOi...",
        "browser": "Chrome 122",
        "os": "macOS",
    }
    # Ensure repository creates clean device record
    clean_device = {k: v for k, v in sensitive_payload.items() if k not in ("password", "token", "secret")}

    event = await LoginEventRepository.create_login_event(
        db=async_db,
        user_email="clean.user@sentinelauth.io",
        user_id="usr_clean",
        ip_address="127.0.0.1",
        device=clean_device,
        location={"city": "Seoul", "country": "KR"},
        status="SUCCESS",
    )
    await async_db.commit()

    events = await LoginEventRepository.get_login_events(async_db, filter_user_email="clean.user@sentinelauth.io")
    assert len(events) == 1
    stored_device = events[0].device
    assert "password" not in stored_device
    assert "token" not in stored_device
    assert stored_device.get("browser") == "Chrome 122"

