"""
SentinelAuth X — Phase 3.1 Step 4 GeoIP Provider Integration & Security Tests.

Validates all 14 mandatory GeoIP resolution and risk evaluation criteria:
  1. Valid public IPv4 lookup (MaxMind GeoLite2 / GeoIP2).
  2. Valid public IPv6 lookup.
  3. Private IP rejection (RFC 1918 / unique local).
  4. Loopback IP rejection.
  5. Reserved / link-local / multicast IP rejection.
  6. Invalid IP input handling.
  7. Missing database handling.
  8. Corrupt database handling (InvalidDatabaseError).
  9. Unknown geographic location (unmapped address in valid database).
  10. Provider failure (HTTP timeout / 500 error / offline failure).
  11. Trusted proxy extraction and spoofing defense.
  12. Risk engine integration (anomalous country, policy whitelist, impossible travel).
  13. No fabricated fallback location (Null-Island guard).
  14. No secret leakage or raw IP leakage in application logs.
"""

import json
import logging
import os
import tempfile
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app.models import LocationModel, RiskEvaluationRequest
from app.risk_engine import evaluate_login_risk
from app.services.location_service import (
    GeoIPService,
    IPParser,
    IPReputationService,
    LocationService,
)

FIXTURE_MMDB_PATH = str(
    Path(__file__).resolve().parent / "fixtures" / "GeoIP2-City-Test.mmdb"
)


@pytest.fixture(autouse=True)
def cleanup_geoip():
    """Ensures GeoIPService reader is closed and environment clean around each test."""
    GeoIPService.close_reader()
    yield
    GeoIPService.close_reader()


# -----------------------------------------------------------------------------
# 1. Valid public IPv4 lookup
# -----------------------------------------------------------------------------
def test_geoip_valid_public_ipv4(monkeypatch):
    monkeypatch.setenv("GEOIP_PROVIDER", "maxmind")
    monkeypatch.setenv("GEOIP_DATABASE_PATH", FIXTURE_MMDB_PATH)

    loc = LocationService.resolve_ip_location("81.2.69.160")
    assert loc.resolution_status == "resolved"
    assert loc.country_code == "GB"
    assert loc.country == "United Kingdom"
    assert loc.city == "London"
    assert loc.region == "England"
    assert loc.timezone == "Europe/London"
    assert loc.latitude == 51.5142
    assert loc.longitude == -0.0931
    assert loc.provider == "maxmind"


# -----------------------------------------------------------------------------
# 2. Valid public IPv6 lookup
# -----------------------------------------------------------------------------
def test_geoip_valid_public_ipv6(monkeypatch):
    monkeypatch.setenv("GEOIP_PROVIDER", "maxmind")
    monkeypatch.setenv("GEOIP_DATABASE_PATH", FIXTURE_MMDB_PATH)

    loc = LocationService.resolve_ip_location("2001:230::")
    assert loc.resolution_status == "resolved"
    assert loc.country_code == "KR"
    assert loc.country == "South Korea"
    assert loc.timezone == "Asia/Seoul"
    assert loc.latitude == 37.0
    assert loc.longitude == 127.5
    assert loc.provider == "maxmind"


# -----------------------------------------------------------------------------
# 3. Private IP rejection (RFC 1918)
# -----------------------------------------------------------------------------
@pytest.mark.parametrize("priv_ip", ["10.0.0.1", "172.16.5.10", "192.168.1.1", "fc00::1"])
def test_geoip_private_ip_rejection(monkeypatch, priv_ip):
    monkeypatch.setenv("GEOIP_PROVIDER", "maxmind")
    monkeypatch.setenv("GEOIP_DATABASE_PATH", FIXTURE_MMDB_PATH)

    loc = LocationService.resolve_ip_location(priv_ip)
    assert loc.resolution_status == "private_reserved"
    assert loc.country == "Private"
    assert loc.city == "Local Network"
    assert loc.latitude is None
    assert loc.longitude is None
    assert loc.country_code is None
    assert loc.provider == "local_cidr"


# -----------------------------------------------------------------------------
# 4. Loopback IP rejection
# -----------------------------------------------------------------------------
@pytest.mark.parametrize("loop_ip", ["127.0.0.1", "127.0.0.5", "127.255.255.254", "::1"])
def test_geoip_loopback_ip_rejection(monkeypatch, loop_ip):
    monkeypatch.setenv("GEOIP_PROVIDER", "maxmind")
    monkeypatch.setenv("GEOIP_DATABASE_PATH", FIXTURE_MMDB_PATH)

    loc = LocationService.resolve_ip_location(loop_ip)
    assert loc.resolution_status == "private_reserved"
    assert loc.country == "Private"
    assert loc.latitude is None
    assert loc.longitude is None


# -----------------------------------------------------------------------------
# 5. Reserved / link-local / multicast IP rejection
# -----------------------------------------------------------------------------
@pytest.mark.parametrize("res_ip", ["240.0.0.1", "169.254.1.1", "224.0.0.1", "fe80::1", "ff02::1"])
def test_geoip_reserved_ip_rejection(monkeypatch, res_ip):
    monkeypatch.setenv("GEOIP_PROVIDER", "maxmind")
    monkeypatch.setenv("GEOIP_DATABASE_PATH", FIXTURE_MMDB_PATH)

    loc = LocationService.resolve_ip_location(res_ip)
    assert loc.resolution_status == "private_reserved"
    assert loc.country == "Private"
    assert loc.latitude is None
    assert loc.longitude is None


# -----------------------------------------------------------------------------
# 6. Invalid IP input handling
# -----------------------------------------------------------------------------
@pytest.mark.parametrize("bad_input", ["999.999.999.999", "not-an-ip", "256.1.1.1", ":::1", "", None])
def test_geoip_invalid_ip_input(monkeypatch, bad_input):
    monkeypatch.setenv("GEOIP_PROVIDER", "maxmind")
    monkeypatch.setenv("GEOIP_DATABASE_PATH", FIXTURE_MMDB_PATH)

    loc = LocationService.resolve_ip_location(bad_input)
    assert loc.resolution_status == "invalid"
    assert loc.country == "Unknown"
    assert loc.city == "Unknown"
    assert loc.latitude is None
    assert loc.longitude is None


# -----------------------------------------------------------------------------
# 7. Missing database handling
# -----------------------------------------------------------------------------
def test_geoip_missing_database(monkeypatch):
    monkeypatch.setenv("GEOIP_PROVIDER", "maxmind")
    monkeypatch.setenv("GEOIP_DATABASE_PATH", "/tmp/nonexistent_geolite2_city_12345.mmdb")

    loc = LocationService.resolve_ip_location("81.2.69.160")
    assert loc.resolution_status == "provider_unavailable"
    assert loc.country == "Unknown"
    assert loc.city == "Unknown"
    assert loc.latitude is None
    assert loc.longitude is None


# -----------------------------------------------------------------------------
# 8. Corrupt database handling
# -----------------------------------------------------------------------------
def test_geoip_corrupt_database(monkeypatch):
    with tempfile.NamedTemporaryFile(suffix=".mmdb", delete=False) as tf:
        tf.write(b"CORRUPTED_GARBAGE_BINARY_STREAM_NOT_A_VALID_MMDB_FORMAT")
        tf.flush()
        corrupt_path = tf.name

    try:
        monkeypatch.setenv("GEOIP_PROVIDER", "maxmind")
        monkeypatch.setenv("GEOIP_DATABASE_PATH", corrupt_path)

        loc = LocationService.resolve_ip_location("81.2.69.160")
        assert loc.resolution_status == "provider_unavailable"
        assert loc.country == "Unknown"
        assert loc.city == "Unknown"
        assert loc.latitude is None
        assert loc.longitude is None
    finally:
        os.unlink(corrupt_path)


# -----------------------------------------------------------------------------
# 9. Unknown geographic location (unmapped address in valid database)
# -----------------------------------------------------------------------------
def test_geoip_unknown_geographic_location(monkeypatch):
    monkeypatch.setenv("GEOIP_PROVIDER", "maxmind")
    monkeypatch.setenv("GEOIP_DATABASE_PATH", FIXTURE_MMDB_PATH)

    # 1.1.1.1 is a valid public IP not indexed in the test fixture database
    loc = LocationService.resolve_ip_location("1.1.1.1")
    assert loc.resolution_status == "unknown"
    assert loc.country == "Unknown"
    assert loc.city == "Unknown"
    assert loc.latitude is None
    assert loc.longitude is None
    assert loc.provider == "maxmind"


# -----------------------------------------------------------------------------
# 10. Provider failure (HTTP timeout / 500 / unreachable endpoint)
# -----------------------------------------------------------------------------
def test_geoip_provider_failure_http(monkeypatch):
    monkeypatch.setenv("GEOIP_PROVIDER", "http")
    monkeypatch.setenv("GEOIP_HTTP_URL", "https://geoip.provider.test/json/{ip}")

    # Case A: HTTP 500 error
    with patch("urllib.request.urlopen", side_effect=urllib.error.HTTPError(None, 500, "Internal Error", {}, None)):
        loc_500 = LocationService.resolve_ip_location("93.184.216.34")
        assert loc_500.resolution_status == "provider_unavailable"
        assert loc_500.country == "Unknown"

    # Case B: Network Timeout
    with patch("urllib.request.urlopen", side_effect=TimeoutError("Connection timed out")):
        loc_to = LocationService.resolve_ip_location("93.184.216.34")
        assert loc_to.resolution_status == "provider_unavailable"
        assert loc_to.country == "Unknown"


# -----------------------------------------------------------------------------
# 11. Trusted proxy extraction and spoofing defense
# -----------------------------------------------------------------------------
def test_geoip_trusted_proxy_handling(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "10.0.0.1/32, 127.0.0.1/32")
    monkeypatch.setenv("TRUST_PRIVATE_PROXIES", "false")

    # A: Request from trusted proxy -> client IP extracted from X-Forwarded-For
    trusted_ip = LocationService.extract_client_ip(
        remote_addr="10.0.0.1",
        headers={"X-Forwarded-For": "203.0.113.195, 10.0.0.1"},
    )
    assert trusted_ip == "203.0.113.195"

    # B: Request from untrusted peer -> spoofed X-Forwarded-For ignored
    untrusted_ip = LocationService.extract_client_ip(
        remote_addr="198.51.100.99",
        headers={"X-Forwarded-For": "8.8.8.8, 1.1.1.1"},
    )
    assert untrusted_ip == "198.51.100.99"


# -----------------------------------------------------------------------------
# 12. Risk engine integration
# -----------------------------------------------------------------------------
def test_geoip_risk_engine_integration(monkeypatch):
    monkeypatch.setenv("GEOIP_PROVIDER", "maxmind")
    monkeypatch.setenv("GEOIP_DATABASE_PATH", FIXTURE_MMDB_PATH)

    now = datetime.now(timezone.utc)

    # Case A: Normal resolved location
    loc_gb = LocationService.resolve_ip_location("81.2.69.160")
    req_gb = RiskEvaluationRequest(
        ip_address="81.2.69.160",
        user_id="user-123",
        user_email="user@test.org",
        organization_id="org-123",
        location=loc_gb,
        is_known_device=True,
    )
    res_gb = evaluate_login_risk(req_gb, policy={}, current_time=now)
    assert res_gb.riskScore < 50
    assert res_gb.recommendedAction == "ALLOW"

    # Case B: High-Risk Sanctioned Country (KP)
    loc_kp = LocationModel(
        city="Pyongyang",
        country="KP",
        countryCode="KP",
        latitude=39.0392,
        longitude=125.7625,
        resolutionStatus="resolved",
        provider="test",
    )
    req_kp = RiskEvaluationRequest(
        ip_address="175.45.176.1",
        user_id="user-123",
        user_email="user@test.org",
        organization_id="org-123",
        location=loc_kp,
    )
    res_kp = evaluate_login_risk(req_kp, policy={}, current_time=now)
    assert any(f.id == "FACTOR-GEO-ANOMALY" for f in res_kp.triggeredFactors)
    assert res_kp.riskScore >= 40

    # Case C: Policy Allowed Countries Whitelist Violation
    policy_whitelist = {"configuration": {"allowed_countries": ["US", "CA"]}}
    res_whitelist_blocked = evaluate_login_risk(req_gb, policy=policy_whitelist, current_time=now)
    assert any(f.id == "FACTOR-POLICY-GEO-DISALLOWED" for f in res_whitelist_blocked.triggeredFactors)

    # Case D: Impossible Travel Anomaly (> 900 km/h)
    # London (51.5142, -0.0931) to Milton (47.2513, -122.3149) ~7500 km in 5 minutes
    past_event = {
        "latitude": 47.2513,
        "longitude": -122.3149,
        "timestamp": datetime.fromtimestamp(now.timestamp() - 300, tz=timezone.utc).isoformat(),
        "country": "US",
        "city": "Milton",
    }
    res_travel = evaluate_login_risk(req_gb, last_event=past_event, policy={}, current_time=now)
    assert any(f.id == "FACTOR-GEO-IMPOSSIBLE-TRAVEL" for f in res_travel.triggeredFactors)
    assert res_travel.riskScore >= 45

    # Case E: Missing GeoIP does NOT penalize or trigger false-positive impossible travel
    loc_unavail = LocationModel(
        city="Unknown",
        country="Unknown",
        resolutionStatus="provider_unavailable",
        provider="none",
    )
    req_unavail = RiskEvaluationRequest(
        ip_address="93.184.216.34",
        user_id="user-123",
        user_email="user@test.org",
        organization_id="org-123",
        location=loc_unavail,
    )
    res_unavail = evaluate_login_risk(req_unavail, last_event=past_event, policy={}, current_time=now)
    # Impossible travel MUST NOT be triggered on missing/unavailable location
    assert not any(f.id == "FACTOR-GEO-IMPOSSIBLE-TRAVEL" for f in res_unavail.triggeredFactors)
    assert not any(f.id == "FACTOR-GEO-ANOMALY" for f in res_unavail.triggeredFactors)


# -----------------------------------------------------------------------------
# 13. No fabricated fallback location (Null-Island guard)
# -----------------------------------------------------------------------------
def test_geoip_no_fabricated_fallback_location(monkeypatch):
    monkeypatch.setenv("GEOIP_PROVIDER", "http")
    monkeypatch.setenv("GEOIP_HTTP_URL", "https://geoip.provider.test/json/{ip}")

    # Provider returns (0.0, 0.0) placeholder coordinates
    null_island_response = json.dumps({
        "country": "Unknown",
        "countryCode": "",
        "city": "Unknown",
        "lat": 0.0,
        "lon": 0.0,
    }).encode("utf-8")

    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.read.return_value = null_island_response
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        loc = LocationService.resolve_ip_location("93.184.216.34")
        assert loc.latitude is None
        assert loc.longitude is None
        assert loc.resolution_status == "unknown"


# -----------------------------------------------------------------------------
# 14. No secret leakage or raw client IP leakage in application logs
# -----------------------------------------------------------------------------
def test_geoip_no_secret_leakage_in_logs(monkeypatch, caplog):
    monkeypatch.setenv("GEOIP_PROVIDER", "http")
    secret_key = "secret_super_confidential_token_xyz"
    monkeypatch.setenv("GEOIP_API_KEY", secret_key)
    monkeypatch.setenv("GEOIP_HTTP_URL", "https://geoip.provider.test/json/{ip}?key={api_key}")

    test_ip = "93.184.216.34"

    with patch("urllib.request.urlopen", side_effect=RuntimeError("Simulated provider outage")):
        with caplog.at_level(logging.WARNING, logger="sentinelauth.location"):
            loc = LocationService.resolve_ip_location(test_ip)
            assert loc.resolution_status == "provider_unavailable"

    log_text = caplog.text
    assert secret_key not in log_text, "Sensitive API key must NOT be leaked into application logs!"
    assert test_ip not in log_text, "Raw client IP address must NOT be leaked into warning logs!"
