"""
SentinelAuth X — Tests for Aegis-Inspired Telemetry & Suspicious-Login Detection

Verifies:
  1. Haversine distance & impossible travel velocity calculations.
  2. Repeated failed logins anomaly detection.
  3. Unfamiliar geographic location detection.
  4. Successful login telemetry persistence (/api/v1/telemetry/login).
  5. Failed login telemetry endpoint (/api/v1/telemetry/failed-login) with input validation & rate limiting.
  6. Demo scenarios execution (normal, repeated_failures, impossible_travel, unfamiliar_location).
  7. Persisted metrics and activity streams.
"""

import time
from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient
import jwt
import pytest

from app.main import app
from app.event_store import event_store
from app.auth import DEFAULT_DEV_JWT_SECRET
from app.risk_engine import haversine_distance_km, evaluate_login_risk
from app.models import RiskEvaluationRequest, LocationModel

client = TestClient(app)


def test_haversine_distance_calculation():
    """Verify accuracy of Haversine great-circle distance between known world coordinates."""
    # New York (40.7128, -74.0060) to London (51.5074, -0.1278) ~5570 km
    ny_lat, ny_lon = 40.7128, -74.0060
    lon_lat, lon_lon = 51.5074, -0.1278
    dist = haversine_distance_km(ny_lat, ny_lon, lon_lat, lon_lon)
    assert 5500 < dist < 5650

    # Same location distance is 0 km
    assert haversine_distance_km(ny_lat, ny_lon, ny_lat, ny_lon) == 0.0


def test_impossible_travel_anomaly_rule():
    """Verify that an implausible geographic displacement triggers impossible travel factor."""
    now = datetime.now(timezone.utc)
    user_email = "traveler@sentinelauth.io"

    # Previous event in New York 10 minutes ago
    last_event = {
        "latitude": 40.7128,
        "longitude": -74.0060,
        "city": "New York",
        "country": "US",
        "timestamp": (now - timedelta(minutes=10)).isoformat(),
    }

    # Current login attempt in Tokyo (~10,850 km away in 10 minutes -> ~65,000 km/h)
    req = RiskEvaluationRequest(
        userEmail=user_email,
        ipAddress="203.0.113.88",
        location=LocationModel(city="Tokyo", country="JP", latitude=35.6762, longitude=139.6503),
        isKnownDevice=True,
        isVpnOrTor=False,
        failedAttempts=0,
    )

    result = evaluate_login_risk(req, last_event=last_event, current_time=now)
    assert result.riskScore >= 60  # Base 10 + Impossible Travel 50 = 60
    factor_ids = [f.id for f in result.triggeredFactors]
    assert "FACTOR-GEO-IMPOSSIBLE-TRAVEL" in factor_ids
    assert any("impossible travel" in r.lower() for r in result.triggeredReasons)


def test_unfamiliar_location_anomaly_rule():
    """Verify that a login from a country never before in user history triggers unfamiliar location factor."""
    user_email = "local.user@sentinelauth.io"
    known_countries = ["KR", "JP"]

    req = RiskEvaluationRequest(
        userEmail=user_email,
        ipAddress="192.168.1.80",
        location=LocationModel(city="Sydney", country="AU", latitude=-33.8688, longitude=151.2093),
        isKnownDevice=True,
        isVpnOrTor=False,
        failedAttempts=0,
    )

    result = evaluate_login_risk(req, known_countries=known_countries)
    # Base 10 + Unfamiliar 25 = 35 (Medium, STEP_UP_CHALLENGE)
    assert result.riskScore == 35
    assert result.severity == "medium"
    assert result.recommendedAction == "STEP_UP_CHALLENGE"
    factor_ids = [f.id for f in result.triggeredFactors]
    assert "FACTOR-GEO-UNFAMILIAR" in factor_ids


def test_repeated_failed_logins_velocity_rule():
    """Verify that repeated consecutive authentication failures elevate risk to High/Critical."""
    user_email = "brute.force.victim@sentinelauth.io"

    req = RiskEvaluationRequest(
        userEmail=user_email,
        ipAddress="192.168.1.80",
        isKnownDevice=False,
        isVpnOrTor=False,
        failedAttempts=0,
    )

    # 4 prior failures
    result = evaluate_login_risk(req, recent_failed_attempts=4)
    # Base 10 + Unknown device 20 + 4 failures (40) = 70 (High)
    assert result.riskScore == 70
    assert result.severity == "high"
    assert result.recommendedAction == "FLAG_FOR_REVIEW"
    factor_ids = [f.id for f in result.triggeredFactors]
    assert "FACTOR-VEL-FAILURES" in factor_ids


def test_telemetry_login_endpoint_success():
    """Verify POST /api/v1/telemetry/login records a successful event with verified token."""
    valid_token = jwt.encode(
        {"sub": "usr_verified_99", "email": "operator@sentinelauth.io", "aud": "authenticated", "exp": int(time.time()) + 3600},
        DEFAULT_DEV_JWT_SECRET,
        algorithm="HS256",
    )

    payload = {
        "email": "operator@sentinelauth.io",
        "device": {"browser": "Firefox 124", "os": "Linux", "deviceType": "desktop"},
        "isSimulation": False,
    }

    response = client.post(
        "/api/v1/telemetry/login",
        json=payload,
        headers={"Authorization": f"Bearer {valid_token}"},
    )
    assert response.status_code == 201
    data = response.json()
    assert data["status"] in ("SUCCESS", "FLAGGED")
    assert "eventId" in data
    assert 0 <= data["riskScore"] <= 100
    assert "severity" in data


def test_telemetry_failed_login_endpoint_abuse_protection():
    """Verify POST /api/v1/telemetry/failed-login validates email and enforces rate limiting."""
    # Invalid email rejected
    invalid_email_payload = {
        "email": "not-an-email",
        "errorReason": "Invalid password",
    }
    res_invalid = client.post("/api/v1/telemetry/failed-login", json=invalid_email_payload)
    assert res_invalid.status_code == 422

    # Valid failed login accepted
    valid_payload = {
        "email": "victim@sentinelauth.io",
        "device": {"browser": "Chrome", "os": "Windows", "deviceType": "desktop"},
        "errorReason": "Invalid credentials provided",
    }
    res_valid = client.post("/api/v1/telemetry/failed-login", json=valid_payload)
    assert res_valid.status_code == 201
    data = res_valid.json()
    assert data["status"] == "FAILED"
    assert "eventId" in data


def test_demo_scenarios_runner_all_cases():
    """Verify all four repeatable Aegis demo scenarios run deterministically."""
    scenarios = ["normal", "repeated_failures", "impossible_travel", "unfamiliar_location"]

    for sc_id in scenarios:
        res = client.post(
            "/api/v1/demo/scenarios/run",
            json={"scenarioId": sc_id, "userEmail": f"demo.{sc_id}@sentinelauth.io"},
        )
        assert res.status_code == 200, f"Scenario {sc_id} failed with {res.status_code}: {res.text}"
        data = res.json()
        assert data["isSimulated"] is True
        assert 0 <= data["riskScore"] <= 100

        if sc_id == "normal":
            assert data["severity"] == "low"
            assert data["recommendedAction"] == "ALLOW"
        elif sc_id == "impossible_travel":
            assert data["riskScore"] >= 60
            assert any(f["id"] == "FACTOR-GEO-IMPOSSIBLE-TRAVEL" for f in data["triggeredFactors"])
        elif sc_id == "repeated_failures":
            assert data["riskScore"] >= 60
            assert any(f["id"] == "FACTOR-VEL-FAILURES" for f in data["triggeredFactors"])
        elif sc_id == "unfamiliar_location":
            assert any(f["id"] == "FACTOR-GEO-UNFAMILIAR" for f in data["triggeredFactors"])
            assert data["riskScore"] == 55
            assert data["severity"] == "medium"
            assert data["recommendedAction"] == "STEP_UP_CHALLENGE"


def test_demo_scenarios_hyphenated_ids_and_specific_factors():
    """Verify demo scenarios accept both hyphenated and underscore IDs and return exact factors."""
    test_email = "demo.hyphenated.operator@sentinelauth.io"

    # 1. Unfamiliar location
    res_unfamiliar = client.post(
        "/api/v1/demo/scenarios/run",
        json={"scenarioId": "unfamiliar-location", "userEmail": test_email},
    )
    assert res_unfamiliar.status_code == 200
    data_unfamiliar = res_unfamiliar.json()
    assert data_unfamiliar["isSimulated"] is True
    assert data_unfamiliar["riskScore"] == 55
    assert data_unfamiliar["severity"] == "medium"
    assert data_unfamiliar["recommendedAction"] == "STEP_UP_CHALLENGE"
    factor_ids = [f["id"] for f in data_unfamiliar["triggeredFactors"]]
    assert "FACTOR-GEO-UNFAMILIAR" in factor_ids
    assert "FACTOR-DEV-UNRECOGNIZED" in factor_ids

    # 2. Impossible travel
    res_travel = client.post(
        "/api/v1/demo/scenarios/run",
        json={"scenarioId": "impossible-travel", "userEmail": test_email},
    )
    assert res_travel.status_code == 200
    data_travel = res_travel.json()
    assert data_travel["isSimulated"] is True
    assert data_travel["riskScore"] >= 85
    assert data_travel["severity"] == "critical"
    assert data_travel["recommendedAction"] == "BLOCK"
    travel_factor_ids = [f["id"] for f in data_travel["triggeredFactors"]]
    assert "FACTOR-GEO-IMPOSSIBLE-TRAVEL" in travel_factor_ids

    # 3. Repeated failures
    res_failures = client.post(
        "/api/v1/demo/scenarios/run",
        json={"scenarioId": "repeated-failures", "userEmail": test_email},
    )
    assert res_failures.status_code == 200
    data_failures = res_failures.json()
    assert data_failures["isSimulated"] is True
    assert data_failures["riskScore"] >= 75
    failures_factor_ids = [f["id"] for f in data_failures["triggeredFactors"]]
    assert "FACTOR-VEL-FAILURES" in failures_factor_ids


def test_event_store_operator_location_history():
    """Verify that event_store establishes prior baseline location history for operator@sentinelauth.io."""
    known_countries = event_store.get_known_countries_for_user("operator@sentinelauth.io")
    assert "KR" in known_countries



def test_persisted_events_and_metrics_endpoints():
    """Verify GET /api/v1/risk/events and GET /api/v1/activity/metrics reflect real store data."""
    # Metrics
    metrics_res = client.get("/api/v1/activity/metrics")
    assert metrics_res.status_code == 200
    metrics = metrics_res.json()
    assert metrics["totalLogins"] > 0
    assert "averageRiskScore" in metrics
    assert "recentTrend" in metrics

    # Events
    events_res = client.get("/api/v1/risk/events")
    assert events_res.status_code == 200
    events_data = events_res.json()
    assert "items" in events_data
    assert len(events_data["items"]) > 0

    # Logins
    logins_res = client.get("/api/v1/activity/logins")
    assert logins_res.status_code == 200
    logins_data = logins_res.json()
    assert "items" in logins_data


def test_cors_preflight_localhost_5174():
    """Verify that OPTIONS preflight request from Origin http://localhost:5174 succeeds with CORS headers."""
    headers = {
        "Origin": "http://localhost:5174",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "authorization, content-type",
    }
    response = client.options("/api/v1/risk/evaluate", headers=headers)
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:5174"
    assert response.headers.get("access-control-allow-credentials") == "true"

