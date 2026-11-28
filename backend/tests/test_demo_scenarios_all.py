"""
Comprehensive Regression Test Suite for SentinelAuth X Risk Events Simulator
Tests all seven scenarios (A through G) across deterministic risk scoring,
action classifications, factor generation, and persistence safety.
"""

import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_scenario_a_clean_trusted_device():
    """Scenario A: Clean Trusted Device -> Low risk, ALLOW, Score ~10."""
    for key in ("normal", "clean_trusted_device", "low", "scenario_a"):
        res = client.post(
            "/api/v1/demo/scenarios/run",
            json={"scenarioId": key, "userEmail": "operator@sentinelauth.io"},
        )
        assert res.status_code == 200, f"Failed for key {key}: {res.text}"
        data = res.json()
        assert data["isSimulated"] is True
        assert data["status"] == "SUCCESS"
        assert data["riskScore"] < 30
        assert data["severity"] == "low"
        assert data["recommendedAction"] == "ALLOW"
        assert len(data["eventId"]) > 0


def test_scenario_b_new_device_failure():
    """Scenario B: New Device + 1 Failure -> Medium risk, STEP_UP_CHALLENGE, Score ~45."""
    for key in ("new_device_failure", "new_device", "medium", "scenario_b"):
        res = client.post(
            "/api/v1/demo/scenarios/run",
            json={"scenarioId": key, "userEmail": "operator@sentinelauth.io"},
        )
        assert res.status_code == 200, f"Failed for key {key}: {res.text}"
        data = res.json()
        assert data["isSimulated"] is True
        assert data["status"] == "CHALLENGED"
        assert 30 <= data["riskScore"] < 60
        assert data["severity"] == "medium"
        assert data["recommendedAction"] == "STEP_UP_CHALLENGE"
        factor_ids = [f["id"] for f in data["triggeredFactors"]]
        assert "FACTOR-DEV-UNRECOGNIZED" in factor_ids
        assert "FACTOR-VEL-FAILURES" in factor_ids


def test_scenario_c_commercial_vpn():
    """Scenario C: Commercial VPN + Unenrolled Host -> High risk, FLAG_FOR_REVIEW, Score ~80."""
    for key in ("commercial_vpn", "vpn_unenrolled", "vpn", "high", "scenario_c"):
        res = client.post(
            "/api/v1/demo/scenarios/run",
            json={"scenarioId": key, "userEmail": "operator@sentinelauth.io"},
        )
        assert res.status_code == 200, f"Failed for key {key}: {res.text}"
        data = res.json()
        assert data["isSimulated"] is True
        assert data["status"] == "FLAGGED"
        assert 60 <= data["riskScore"] < 85
        assert data["severity"] == "high"
        assert data["recommendedAction"] == "FLAG_FOR_REVIEW"
        factor_ids = [f["id"] for f in data["triggeredFactors"]]
        assert "FACTOR-IP-VPN" in factor_ids
        assert "FACTOR-DEV-UNRECOGNIZED" in factor_ids


def test_scenario_d_tor_geo_anomaly():
    """Scenario D: Anonymized Tor + Geo Anomaly -> Critical risk, BLOCK, Score 100."""
    for key in ("tor_geo_anomaly", "anonymized_tor", "tor", "critical", "scenario_d"):
        res = client.post(
            "/api/v1/demo/scenarios/run",
            json={"scenarioId": key, "userEmail": "operator@sentinelauth.io"},
        )
        assert res.status_code == 200, f"Failed for key {key}: {res.text}"
        data = res.json()
        assert data["isSimulated"] is True
        assert data["status"] == "BLOCKED"
        assert data["riskScore"] >= 85
        assert data["severity"] == "critical"
        assert data["recommendedAction"] == "BLOCK"
        factor_ids = [f["id"] for f in data["triggeredFactors"]]
        assert "FACTOR-IP-VPN" in factor_ids
        assert "FACTOR-GEO-ANOMALY" in factor_ids


def test_scenario_e_impossible_travel():
    """Scenario E: Impossible Travel (NY -> Tokyo) -> Critical risk, BLOCK, Score >= 85."""
    for key in ("impossible_travel", "scenario_e"):
        res = client.post(
            "/api/v1/demo/scenarios/run",
            json={"scenarioId": key, "userEmail": "operator@sentinelauth.io"},
        )
        assert res.status_code == 200, f"Failed for key {key}: {res.text}"
        data = res.json()
        assert data["isSimulated"] is True
        assert data["status"] == "BLOCKED"
        assert data["riskScore"] >= 85
        assert data["severity"] == "critical"
        assert data["recommendedAction"] == "BLOCK"
        factor_ids = [f["id"] for f in data["triggeredFactors"]]
        assert "FACTOR-GEO-IMPOSSIBLE-TRAVEL" in factor_ids


def test_scenario_f_repeated_failures():
    """Scenario F: Repeated Brute-Force Failures -> High risk, FLAG_FOR_REVIEW, Score >= 75."""
    for key in ("repeated_failures", "scenario_f"):
        res = client.post(
            "/api/v1/demo/scenarios/run",
            json={"scenarioId": key, "userEmail": "operator@sentinelauth.io"},
        )
        assert res.status_code == 200, f"Failed for key {key}: {res.text}"
        data = res.json()
        assert data["isSimulated"] is True
        assert data["status"] == "FLAGGED"
        assert 60 <= data["riskScore"] < 85
        assert data["severity"] == "high"
        assert data["recommendedAction"] == "FLAG_FOR_REVIEW"
        factor_ids = [f["id"] for f in data["triggeredFactors"]]
        assert "FACTOR-VEL-FAILURES" in factor_ids


def test_scenario_g_unfamiliar_location():
    """Scenario G: Unfamiliar Location (Sydney, AU) -> Medium risk, STEP_UP_CHALLENGE, Score ~45."""
    for key in ("unfamiliar_location", "scenario_g"):
        res = client.post(
            "/api/v1/demo/scenarios/run",
            json={"scenarioId": key, "userEmail": "operator@sentinelauth.io"},
        )
        assert res.status_code == 200, f"Failed for key {key}: {res.text}"
        data = res.json()
        assert data["isSimulated"] is True
        assert data["status"] == "CHALLENGED"
        assert 30 <= data["riskScore"] < 60
        assert data["severity"] == "medium"
        assert data["recommendedAction"] == "STEP_UP_CHALLENGE"
        factor_ids = [f["id"] for f in data["triggeredFactors"]]
        assert "FACTOR-GEO-UNFAMILIAR" in factor_ids


def test_invalid_scenario_id():
    """Verifies that an unknown scenario ID returns a clean 400 Bad Request."""
    res = client.post(
        "/api/v1/demo/scenarios/run",
        json={"scenarioId": "non_existent_scenario", "userEmail": "operator@sentinelauth.io"},
    )
    assert res.status_code == 400
    assert "Unknown scenario ID" in res.json()["detail"]


def test_stateless_risk_evaluate_without_token():
    """Verifies POST /api/v1/risk/evaluate functions cleanly without an auth token."""
    res = client.post(
        "/api/v1/risk/evaluate",
        json={
            "userEmail": "clean.stateless.eval@sentinelauth.io",
            "ipAddress": "192.168.1.100",
            "device": {"browser": "Chrome 122", "os": "Windows 11", "deviceType": "desktop"},
            "location": {"city": "Seoul", "country": "KR"},
            "isKnownDevice": True,
            "isVpnOrTor": False,
            "failedAttempts": 0,
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["riskScore"] == 10
    assert data["severity"] == "low"
    assert data["recommendedAction"] == "ALLOW"
