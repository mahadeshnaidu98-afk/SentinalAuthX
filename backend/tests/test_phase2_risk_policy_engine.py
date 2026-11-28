"""
Phase 2 Comprehensive Test Suite.
Validates:
- Intelligent Risk Engine (configurable weights, thresholds, explainable factors)
- Adaptive Authentication Policy Modes (MONITOR, CHALLENGE, ENFORCE)
- Policy Restrictions (allowed_countries whitelist)
- Device and Location Services (fingerprinting, trust status, revocation)
- Automated Security Alerts (critical block, impossible travel, triage resolution)
- Administrative Audit Logging (immutable record creation)
- Phase 2 REST API endpoints (/api/v1/policies, /api/v1/devices, /api/v1/alerts, /api/v1/audit-logs)
"""

import pytest
import time
import jwt
from fastapi.testclient import TestClient
from datetime import datetime, timezone

from app.main import app
from app.models import RiskEvaluationRequest, LocationModel, DeviceModel
from app.risk_engine import evaluate_login_risk, classify_risk
from app.services.device_service import DeviceService
from app.services.location_service import LocationService
from app.auth import get_jwt_verification_secret

client = TestClient(app)


def create_token(user_id: str, email: str, role: str = "admin") -> str:
    payload = {
        "sub": user_id,
        "email": email,
        "role": role,
        "aud": "authenticated",
        "exp": int(time.time()) + 3600,
    }
    return jwt.encode(payload, get_jwt_verification_secret(), algorithm="HS256")


# ============================================================================
# 1. Intelligent Risk Engine Tests
# ============================================================================

def test_classify_risk_thresholds():
    """Verify default risk classification bands."""
    assert classify_risk(10) == ("low", "ALLOW")
    assert classify_risk(30) == ("medium", "STEP_UP_CHALLENGE")
    assert classify_risk(59) == ("medium", "STEP_UP_CHALLENGE")
    assert classify_risk(60) == ("high", "FLAG_FOR_REVIEW")
    assert classify_risk(84) == ("high", "FLAG_FOR_REVIEW")
    assert classify_risk(85) == ("critical", "BLOCK")
    assert classify_risk(100) == ("critical", "BLOCK")


def test_classify_risk_custom_policy_thresholds():
    """Verify custom thresholds passed via policy configuration."""
    custom_th = {
        "challenge_threshold": 25,
        "flag_threshold": 50,
        "auto_block_threshold": 75,
    }
    assert classify_risk(24, custom_th) == ("low", "ALLOW")
    assert classify_risk(25, custom_th) == ("medium", "STEP_UP_CHALLENGE")
    assert classify_risk(50, custom_th) == ("high", "FLAG_FOR_REVIEW")
    assert classify_risk(75, custom_th) == ("critical", "BLOCK")


# ============================================================================
# 2. Adaptive Authentication Policy Modes (MONITOR vs CHALLENGE vs ENFORCE)
# ============================================================================

def test_policy_mode_monitor():
    """In MONITOR mode, risk score is calculated but recommendedAction is always ALLOW."""
    req = RiskEvaluationRequest(
        userEmail="monitored@example.com",
        ipAddress="10.99.1.1",  # Suspicious TOR/VPN IP (+35)
        isKnownDevice=False,   # Unknown device (+20)
        isVpnOrTor=True,
        failedAttempts=3,      # Failures (+40) -> Total score >= 85
    )

    policy_monitor = {
        "enforcement_mode": "MONITOR",
        "configuration": {"auto_block_threshold": 80},
    }

    result = evaluate_login_risk(req, policy=policy_monitor)
    assert result.riskScore >= 80
    assert result.severity == "critical"
    # Action must be ALLOW because policy is in observation/MONITOR mode
    assert result.recommendedAction == "ALLOW"
    assert "MONITOR" in result.explanation


def test_policy_mode_challenge():
    """In CHALLENGE mode, elevated risk results in STEP_UP_CHALLENGE, never direct BLOCK."""
    req = RiskEvaluationRequest(
        userEmail="challenged@example.com",
        ipAddress="10.99.1.1",
        isKnownDevice=False,
        isVpnOrTor=True,
        failedAttempts=3,
    )

    policy_challenge = {
        "enforcement_mode": "CHALLENGE",
        "configuration": {"challenge_threshold": 30},
    }

    result = evaluate_login_risk(req, policy=policy_challenge)
    assert result.riskScore >= 80
    assert result.recommendedAction == "STEP_UP_CHALLENGE"


def test_policy_mode_enforce():
    """In ENFORCE mode, critical score results in BLOCK."""
    req = RiskEvaluationRequest(
        userEmail="enforced@example.com",
        ipAddress="10.99.1.1",
        isKnownDevice=False,
        isVpnOrTor=True,
        failedAttempts=3,
    )

    policy_enforce = {
        "enforcement_mode": "ENFORCE",
        "configuration": {"auto_block_threshold": 80},
    }

    result = evaluate_login_risk(req, policy=policy_enforce)
    assert result.riskScore >= 80
    assert result.recommendedAction == "BLOCK"


# ============================================================================
# 3. Policy Whitelist (allowed_countries)
# ============================================================================

def test_policy_allowed_countries_enforce():
    """Disallowed country triggers policy violation and BLOCK in ENFORCE mode."""
    req = RiskEvaluationRequest(
        userEmail="user@example.com",
        ipAddress="198.51.100.1",
        location=LocationModel(city="Frankfurt", country="DE", latitude=50.11, longitude=8.68),
        isKnownDevice=True,
    )

    # Policy allows only US and CA
    policy = {
        "enforcement_mode": "ENFORCE",
        "configuration": {"allowed_countries": ["US", "CA"]},
    }

    result = evaluate_login_risk(req, policy=policy)
    assert any(f.id == "FACTOR-POLICY-GEO-DISALLOWED" for f in result.triggeredFactors)
    assert result.recommendedAction == "BLOCK"
    assert result.severity == "critical"


def test_policy_allowed_countries_permitted():
    """Permitted country does not trigger geo violation."""
    req = RiskEvaluationRequest(
        userEmail="user@example.com",
        ipAddress="127.0.0.1",
        location=LocationModel(city="New York", country="US", latitude=40.71, longitude=-74.00),
        isKnownDevice=True,
    )

    policy = {
        "enforcement_mode": "ENFORCE",
        "configuration": {"allowed_countries": ["US", "CA"]},
    }

    result = evaluate_login_risk(req, policy=policy)
    assert not any(f.id == "FACTOR-POLICY-GEO-DISALLOWED" for f in result.triggeredFactors)
    assert result.recommendedAction == "ALLOW"


# ============================================================================
# 4. Device and Location Intelligence Services
# ============================================================================

def test_device_fingerprint_generation():
    """Fingerprint generation must be deterministic, privacy-preserving, and non-empty."""
    fp1 = DeviceService.generate_device_fingerprint("Chrome", "macOS", "desktop", "user-123")
    fp2 = DeviceService.generate_device_fingerprint("Chrome", "macOS", "desktop", "user-123")
    fp3 = DeviceService.generate_device_fingerprint("Firefox", "macOS", "desktop", "user-123")

    assert fp1.startswith("DEV-")
    assert fp1 == fp2  # Deterministic
    assert fp1 != fp3  # Different browser yields different fingerprint


def test_location_impossible_travel():
    """Haversine travel velocity calculation flags impossible speed (>900 km/h)."""
    last_event = {
        "latitude": 37.7749,
        "longitude": -122.4194,  # San Francisco
        "timestamp": "2026-11-25T10:00:00+00:00",
    }
    # Current login in London (approx 8600 km away) 30 minutes later
    current_time = datetime.fromisoformat("2026-11-25T10:30:00+00:00")
    is_impossible, dist, speed = LocationService.check_impossible_travel(
        last_event=last_event,
        current_lat=51.5074,
        current_lon=-0.1278,
        current_time=current_time,
    )

    assert is_impossible is True
    assert dist > 8000
    assert speed > 900.0


# ============================================================================
# 5. REST API Endpoints (Policies, Devices, Alerts, Audit Logs)
# ============================================================================

def test_api_policies_list():
    """GET /api/v1/policies returns zero-trust policies."""
    token = create_token("usr_sec_admin", "admin@sentinelauth.io")
    response = client.get("/api/v1/policies", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) >= 2
    assert "thresholdScore" in data[0]
    assert "enforcementMode" in data[0]


def test_api_devices_list():
    """GET /api/v1/devices returns device list."""
    token = create_token("usr_sec_admin", "admin@sentinelauth.io")
    response = client.get("/api/v1/devices", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) >= 1
    assert "deviceName" in data[0]
    assert "isTrusted" in data[0]


def test_api_device_revoke():
    """POST /api/v1/devices/{id}/revoke returns success."""
    token = create_token("usr_sec_admin", "admin@sentinelauth.io")
    response = client.post("/api/v1/devices/DEV-001/revoke", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "revoked"


def test_api_alerts_list():
    """GET /api/v1/alerts returns alerts envelope."""
    token = create_token("usr_sec_admin", "admin@sentinelauth.io")
    response = client.get("/api/v1/alerts", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    data = response.json()
    assert "items" in data
    assert "total" in data


def test_api_alerts_resolve():
    """POST /api/v1/alerts/{id}/resolve returns success."""
    token = create_token("usr_sec_admin", "admin@sentinelauth.io")
    response = client.post("/api/v1/alerts/ALT-001/resolve", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "resolved"


def test_api_audit_logs():
    """GET /api/v1/audit-logs returns audit log envelope."""
    token = create_token("usr_sec_admin", "admin@sentinelauth.io")
    response = client.get("/api/v1/audit-logs", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    data = response.json()
    assert "items" in data
    assert "total" in data


# ============================================================================
# 6. Database Persistence & Isolation Tests for Phase 2 Repositories
# ============================================================================

import pytest_asyncio
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.pool import StaticPool
from app.db.models import Base, OrganizationDB
from app.repositories import PolicyRepository, DeviceRepository, AlertRepository, AuditLogRepository
from app.services import PolicyService, DeviceService, AlertService


@pytest_asyncio.fixture
async def async_db():
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        echo=False,
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autocommit=False,
        autoflush=False,
    )
    async with session_factory() as session:
        # Create sample organizations
        org_a = OrganizationDB(id="00000000-0000-0000-0000-000000000001", name="Alpha Corp")
        org_b = OrganizationDB(id="00000000-0000-0000-0000-000000000002", name="Beta LLC")
        session.add_all([org_a, org_b])
        await session.commit()
        yield session

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest.mark.asyncio
async def test_policy_service_crud_and_isolation(async_db: AsyncSession):
    """Test policy creation, listing, updating, and strict tenant isolation."""
    org_a = "00000000-0000-0000-0000-000000000001"
    org_b = "00000000-0000-0000-0000-000000000002"

    policy_a = await PolicyService.create_policy(
        db=async_db,
        organization_id=org_a,
        name="Alpha Zero Trust",
        enforcement_mode="ENFORCE",
        configuration={"auto_block_threshold": 80},
    )
    await async_db.commit()

    # Verify listing and tenant isolation
    policies_a = await PolicyService.get_organization_policies(async_db, org_a)
    policies_b = await PolicyService.get_organization_policies(async_db, org_b)
    assert len(policies_a) == 1
    assert policies_a[0].name == "Alpha Zero Trust"
    assert len(policies_b) == 0  # Beta cannot see Alpha's policy

    # Verify active policy
    active = await PolicyService.get_active_policy(async_db, org_a)
    assert active is not None
    assert active.id == policy_a.id

    # Toggle policy
    updated = await PolicyService.toggle_policy(async_db, org_a, policy_a.id, is_enabled=False)
    await async_db.commit()
    assert updated is not None
    assert updated.is_enabled is False

    # Verify audit log was recorded
    logs = await AuditLogRepository.get_audit_logs(async_db, org_a)
    assert len(logs) >= 2
    actions = [l.action for l in logs]
    assert "CREATE_SECURITY_POLICY" in actions
    assert "TOGGLE_SECURITY_POLICY" in actions


@pytest.mark.asyncio
async def test_device_service_registration_and_revocation(async_db: AsyncSession):
    """Test device registration, trust check, revocation, and audit logging."""
    org_a = "00000000-0000-0000-0000-000000000001"
    device_info = {"browser": "Firefox", "os": "Linux", "deviceType": "desktop"}

    device = await DeviceService.register_or_update_device(
        db=async_db,
        organization_id=org_a,
        device_dict=device_info,
        ip_address="192.168.1.50",
        user_id="user_alpha_1",
        is_trusted=True,
    )
    await async_db.commit()

    assert device.is_trusted is True
    assert "Firefox" in device.device_name

    # Check trust
    is_trusted = await DeviceService.check_device_trust(
        db=async_db,
        organization_id=org_a,
        device_id=device.device_id,
        user_id="user_alpha_1",
    )
    assert is_trusted is True

    # Revoke trust
    revoked = await DeviceService.revoke_device(
        db=async_db,
        organization_id=org_a,
        device_record_id=device.id,
        actor_id="admin_1",
    )
    await async_db.commit()
    assert revoked is True

    is_trusted_after = await DeviceService.check_device_trust(
        db=async_db,
        organization_id=org_a,
        device_id=device.device_id,
        user_id="user_alpha_1",
    )
    assert is_trusted_after is False

    # Check audit log
    logs = await AuditLogRepository.get_audit_logs(async_db, org_a)
    assert any(l.action == "REVOKE_DEVICE_TRUST" for l in logs)


@pytest.mark.asyncio
async def test_alert_service_generation_and_resolution(async_db: AsyncSession):
    """Test automated alert generation for critical events and resolution workflows."""
    org_a = "00000000-0000-0000-0000-000000000001"

    # Automated alerts for critical risk score and impossible travel
    alerts = await AlertService.evaluate_and_create_alerts(
        db=async_db,
        organization_id=org_a,
        login_event_id=None,
        user_email="victim@example.com",
        risk_score=90,
        severity="critical",
        recommended_action="BLOCK",
        triggered_factors=[
            {"id": "FACTOR-GEO-IMPOSSIBLE-TRAVEL", "name": "Impossible Travel Anomaly"},
        ],
    )
    await async_db.commit()

    # Both critical block and impossible travel alerts should be generated
    assert len(alerts) == 2
    types = [a.alert_type for a in alerts]
    assert "CRITICAL_RISK" in types
    assert "IMPOSSIBLE_TRAVEL" in types

    # Resolve first alert
    resolved = await AlertService.resolve_alert(
        db=async_db,
        organization_id=org_a,
        alert_id=alerts[0].id,
        resolved_by="admin_sec_1",
    )
    await async_db.commit()
    assert resolved is not None
    assert resolved.is_resolved is True
    assert resolved.resolved_by == "admin_sec_1"

    # Verify unresolved count
    unresolved_alerts = await AlertService.get_alerts(async_db, org_a, unresolved_only=True)
    assert len(unresolved_alerts) == 1

