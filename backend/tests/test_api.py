import sys
import time
import jwt
from pathlib import Path

# Ensure backend directory is in sys.path
backend_dir = Path(__file__).resolve().parent.parent
if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))

from fastapi.testclient import TestClient
from app.main import app
from app.auth import DEFAULT_DEV_JWT_SECRET

client = TestClient(app)


def test_health_check():
    """Verify health endpoints return healthy service status."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "sentinelauth-x-risk-engine"
    assert "timestamp" in data

    # Verify versioned health endpoint
    v1_response = client.get("/api/v1/health")
    assert v1_response.status_code == 200
    assert v1_response.json()["status"] == "healthy"


def test_version_endpoint():
    """Verify version endpoint metadata."""
    response = client.get("/api/v1/version")
    assert response.status_code == 200
    assert response.json()["version"] == "0.1.0"


def test_risk_evaluate_baseline_low():
    """Verify baseline risk assessment for trusted known device."""
    payload = {
        "userEmail": "operator@sentinelauth.io",
        "ipAddress": "192.168.1.50",
        "device": {
            "browser": "Chrome",
            "os": "Windows",
            "deviceType": "desktop"
        },
        "isKnownDevice": True,
        "isVpnOrTor": False,
        "failedAttempts": 0
    }
    response = client.post("/api/v1/risk/evaluate", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["riskScore"] == 10
    assert data["severity"] == "low"
    assert data["recommendedAction"] == "ALLOW"
    assert data["isDevelopmentEngine"] is True
    assert len(data["triggeredFactors"]) == 0


def test_risk_evaluate_vpn_and_unknown_device():
    """Verify elevated risk when VPN and unrecognized hardware are detected."""
    payload = {
        "userEmail": "analyst@sentinelauth.io",
        "ipAddress": "198.51.100.22",  # Flagged VPN prefix
        "isKnownDevice": False,
        "isVpnOrTor": False,
        "failedAttempts": 1
    }
    response = client.post("/api/v1/risk/evaluate", json=payload)
    assert response.status_code == 200
    data = response.json()
    # 10 base + 35 VPN + 20 unknown device + 15 failed attempt = 80 (High Risk)
    assert data["riskScore"] == 80
    assert data["severity"] == "high"
    assert data["recommendedAction"] == "FLAG_FOR_REVIEW"
    assert len(data["triggeredFactors"]) == 3
    assert "impactScore" in data["triggeredFactors"][0]


def test_risk_evaluate_medium_step_up():
    """Verify medium severity and STEP_UP_CHALLENGE action (e.g. unknown device + 1 failure)."""
    payload = {
        "userEmail": "engineer@sentinelauth.io",
        "ipAddress": "192.168.1.10",
        "isKnownDevice": False,  # +20
        "isVpnOrTor": False,
        "failedAttempts": 1,     # +15 -> Total 10 + 20 + 15 = 45 (Medium)
    }
    response = client.post("/api/v1/risk/evaluate", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert 30 <= data["riskScore"] < 60
    assert data["severity"] == "medium"
    assert data["recommendedAction"] == "STEP_UP_CHALLENGE"


def test_risk_evaluate_critical_block():
    """Verify critical severity and BLOCK action on multiple high-risk signals."""
    payload = {
        "userEmail": "target@sentinelauth.io",
        "ipAddress": "10.99.1.1",
        "location": {"city": "Unknown", "country": "KP"},
        "isKnownDevice": False,
        "isVpnOrTor": True,
        "failedAttempts": 3
    }
    response = client.post("/api/v1/risk/evaluate", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["riskScore"] >= 85
    assert data["severity"] == "critical"
    assert data["recommendedAction"] == "BLOCK"


def test_risk_evaluate_score_clamping_and_headers():
    """Verify risk scores never exceed 100 and development disclosure headers are set."""
    payload = {
        "userEmail": "overload@sentinelauth.io",
        "ipAddress": "10.99.1.1",
        "location": {"country": "KP"},
        "isKnownDevice": False,
        "isVpnOrTor": True,
        "failedAttempts": 10  # Excessive attempts
    }
    valid_token = jwt.encode(
        {"sub": "usr_test_operator", "email": "overload@sentinelauth.io", "aud": "authenticated", "exp": int(time.time()) + 3600},
        DEFAULT_DEV_JWT_SECRET,
        algorithm="HS256",
    )
    response = client.post(
        "/api/v1/risk/evaluate",
        json=payload,
        headers={"Authorization": f"Bearer {valid_token}"}
    )
    assert response.status_code == 200
    assert response.headers.get("x-sentinel-engine") == "Development-Deterministic"
    assert response.headers.get("x-sentinel-auth-provided") == "true"
    assert response.headers.get("x-sentinel-auth-status") == "Authenticated"
    data = response.json()
    assert data["riskScore"] <= 100
    assert data["riskScore"] >= 0
    assert data["severity"] == "critical"
    assert data["recommendedAction"] == "BLOCK"


def test_risk_evaluate_validation_error():
    """Verify 422 HTTP error when payload fails schema validation."""
    response = client.post("/api/v1/risk/evaluate", json={"invalidField": 123})
    assert response.status_code == 422


def test_telemetry_and_policy_endpoints():
    """Verify telemetry and policy endpoints return valid structures."""
    events_res = client.get("/api/v1/risk/events")
    assert events_res.status_code == 200
    assert "items" in events_res.json()

    metrics_res = client.get("/api/v1/activity/metrics")
    assert metrics_res.status_code == 200
    assert metrics_res.json()["totalLogins"] > 0

    policies_res = client.get("/api/v1/policies")
    assert policies_res.status_code == 200
    assert len(policies_res.json()) >= 2
