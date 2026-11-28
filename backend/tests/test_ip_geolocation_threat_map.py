"""
Phase 4 — IP Geolocation & Live Threat Map Test Suite
Covers all safety, accuracy, privacy, RBAC, tenant isolation, and impossible-travel requirements.
"""

import time
import uuid
import pytest
import jwt
from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from app.main import app
from app.auth import get_jwt_verification_secret
from app.services.location_service import GeoIPService, IPParser, LocationService, IPReputationService
from app.event_store import event_store

client = TestClient(app)

DEV_SECRET = get_jwt_verification_secret()
ORG_A = "11111111-1111-1111-1111-111111111111"
ORG_B = "22222222-2222-2222-2222-222222222222"
USER_A = "33333333-3333-3333-3333-333333333333"
USER_B = "44444444-4444-4444-4444-444444444444"


@pytest.fixture(autouse=True)
def disable_rate_limits(monkeypatch):
    monkeypatch.setenv("DISABLE_RATE_LIMIT", "true")
    from app.middleware.rate_limit import limiter
    limiter.reset()


def make_token(user_id: str, email: str, org_id: str) -> str:
    return jwt.encode(
        {
            "sub": user_id,
            "email": email,
            "organization_id": org_id,
            "role": "authenticated",
            "aud": "authenticated",
            "exp": int(time.time()) + 3600,
        },
        DEV_SECRET,
        algorithm="HS256",
    )


# ============================================================================
# 1. IP VALIDATION, DOCUMENTATION RANGES & GEOLOCATION SAFETY
# ============================================================================

@pytest.mark.parametrize(
    "doc_ip",
    ["192.0.2.10", "198.51.100.42", "203.0.113.88", "2001:db8::1"],
)
def test_documentation_and_test_ips_never_geolocated(doc_ip):
    intel = GeoIPService.lookup_ip_intelligence(doc_ip)
    assert intel["eligible"] is False
    assert intel["ipCategory"] == "documentation_test"
    assert intel["resolutionStatus"] == "private_reserved"
    assert intel["message"] == "Geolocation unavailable — reserved/test IP address."
    assert intel["latitude"] is None
    assert intel["longitude"] is None


@pytest.mark.parametrize(
    "reserved_ip",
    ["10.0.0.1", "172.16.5.4", "192.168.1.50", "127.0.0.1", "::1", "169.254.1.1", "240.0.0.1"],
)
def test_private_loopback_linklocal_reserved_ips_rejected(reserved_ip):
    intel = GeoIPService.lookup_ip_intelligence(reserved_ip)
    assert intel["eligible"] is False
    assert intel["resolutionStatus"] == "private_reserved"
    assert intel["message"] == "Geolocation unavailable — reserved/test IP address."
    assert intel["latitude"] is None
    assert intel["longitude"] is None


@pytest.mark.parametrize("bad_ip", ["not-an-ip", "999.999.999.999", "", None])
def test_invalid_or_missing_ip_handled_safely(bad_ip):
    intel = GeoIPService.lookup_ip_intelligence(bad_ip)
    assert intel["eligible"] is False
    assert intel["resolutionStatus"] == "invalid"
    assert intel["latitude"] is None
    assert intel["longitude"] is None


def test_valid_public_ipv4_and_ipv6_geolocation_with_test_mmdb(monkeypatch):
    # Ensure MaxMind test DB resolves known test fixture public IPs (e.g., 81.2.69.142 in GeoIP2-City-Test.mmdb)
    monkeypatch.setenv("GEOIP_PROVIDER", "maxmind")
    monkeypatch.setenv("GEOIP_DATABASE_PATH", "backend/tests/fixtures/GeoIP2-City-Test.mmdb")
    GeoIPService.close_reader()

    intel_v4 = GeoIPService.lookup_ip_intelligence("81.2.69.142")
    assert intel_v4["eligible"] is True
    assert intel_v4["ipVersion"] == 4
    assert intel_v4["resolutionStatus"] == "resolved"
    assert intel_v4["countryCode"] == "GB"
    assert intel_v4["city"] == "London"
    assert intel_v4["latitude"] is not None
    assert intel_v4["longitude"] is not None
    assert intel_v4["isTestDatabase"] is True

    # IPv6 in GeoIP2-City-Test.mmdb (2001:218::)
    intel_v6 = GeoIPService.lookup_ip_intelligence("2001:218::1")
    assert intel_v6["eligible"] is True
    assert intel_v6["ipVersion"] == 6
    assert intel_v6["resolutionStatus"] in ("resolved", "unknown")


def test_geoip_database_unavailable_and_unknown_location(monkeypatch):
    monkeypatch.setenv("GEOIP_PROVIDER", "maxmind")
    monkeypatch.setenv("GEOIP_DATABASE_PATH", "/nonexistent/path/GeoLite2-City.mmdb")
    GeoIPService.close_reader()

    intel_unavail = GeoIPService.lookup_ip_intelligence("8.8.8.8")
    assert intel_unavail["eligible"] is True
    assert intel_unavail["resolutionStatus"] == "provider_unavailable"
    assert intel_unavail["latitude"] is None

    monkeypatch.setenv("GEOIP_DATABASE_PATH", "backend/tests/fixtures/GeoIP2-City-Test.mmdb")
    GeoIPService.close_reader()
    # Unmapped public IP in small test DB -> unknown
    intel_unk = GeoIPService.lookup_ip_intelligence("8.8.8.8")
    assert intel_unk["eligible"] is True
    assert intel_unk["resolutionStatus"] == "unknown"
    assert intel_unk["latitude"] is None


def test_null_island_and_invalid_coordinates_rejected():
    assert GeoIPService._is_valid_coordinates(0.0, 0.0) is False
    assert GeoIPService._is_valid_coordinates(None, 10.0) is False
    assert GeoIPService._is_valid_coordinates(95.0, 10.0) is False
    assert GeoIPService._is_valid_coordinates(51.5, -0.12) is True


def test_tor_and_vpn_classification(monkeypatch):
    IPReputationService.reset_feeds()
    IPReputationService.load_feed_lines(["198.51.100.0/24"], feed_type="vpn", source="test_vpn")
    rep_tor = IPReputationService.evaluate_reputation("185.220.101.5")
    assert rep_tor["isTor"] is True

    # Public Tor IP intelligence
    monkeypatch.setenv("GEOIP_PROVIDER", "none")
    intel_tor = GeoIPService.lookup_ip_intelligence("185.220.101.5")
    assert intel_tor["isTor"] is True
    assert intel_tor["isVpn"] is True


# ============================================================================
# 2. IMPOSSIBLE TRAVEL VISUALIZATION & ROUTE SAFETY
# ============================================================================

def test_impossible_travel_segments_same_user_vs_unrelated_users():
    now = datetime.now(timezone.utc)
    t1 = (now - timedelta(minutes=5)).isoformat()
    t2 = now.isoformat()

    events = [
        # Alice: NY -> Tokyo in 5 min (>900 km/h) => IMPOSSIBLE TRAVEL
        {
            "id": "evt-alice-1",
            "userId": USER_A,
            "userEmail": "alice@example.com",
            "ipAddress": "1.1.1.1",
            "timestamp": t1,
            "location": {"city": "New York", "country": "US", "latitude": 40.7128, "longitude": -74.0060, "resolutionStatus": "resolved"},
            "triggeredFactors": [],
            "isSimulated": False,
        },
        {
            "id": "evt-alice-2",
            "userId": USER_A,
            "userEmail": "alice@example.com",
            "ipAddress": "2.2.2.2",
            "timestamp": t2,
            "location": {"city": "Tokyo", "country": "JP", "latitude": 35.6762, "longitude": 139.6503, "resolutionStatus": "resolved"},
            "triggeredFactors": [{"id": "FACTOR-GEO-IMPOSSIBLE-TRAVEL", "name": "Impossible Travel"}],
            "isSimulated": False,
        },
        # Bob: London at same time -> must NEVER be connected to Alice!
        {
            "id": "evt-bob-1",
            "userId": USER_B,
            "userEmail": "bob@example.com",
            "ipAddress": "81.2.69.142",
            "timestamp": t2,
            "location": {"city": "London", "country": "GB", "latitude": 51.5142, "longitude": -0.0931, "resolutionStatus": "resolved"},
            "triggeredFactors": [],
            "isSimulated": False,
        },
        # Alice with Null-Island / private IP -> must be skipped
        {
            "id": "evt-alice-bad",
            "userId": USER_A,
            "userEmail": "alice@example.com",
            "ipAddress": "127.0.0.1",
            "timestamp": (now + timedelta(minutes=1)).isoformat(),
            "location": {"city": "Local", "country": "Private", "latitude": 0.0, "longitude": 0.0, "resolutionStatus": "private_reserved"},
            "triggeredFactors": [],
            "isSimulated": False,
        },
    ]

    segments = LocationService.compute_impossible_travel_segments(events)
    assert len(segments) == 1
    seg = segments[0]
    assert seg["userEmail"] == "alice@example.com"
    assert seg["fromEventId"] == "evt-alice-1"
    assert seg["toEventId"] == "evt-alice-2"
    assert seg["distanceKm"] > 10000.0
    assert seg["impliedVelocityKmh"] > 900.0
    assert seg["isSuspicious"] is True
    assert seg["thresholdKmh"] == 900.0


# ============================================================================
# 3. API AUTHORIZATION, TENANT ISOLATION, AUDIT MAP & SIMULATED DISTINCTION
# ============================================================================

def test_unauthorized_map_and_geoip_requests_rejected():
    res_map = client.get("/api/v1/risk/map/events")
    assert res_map.status_code == 401

    res_geo = client.get("/api/v1/risk/geoip/81.2.69.142")
    assert res_geo.status_code == 401

    res_it = client.get("/api/v1/risk/map/impossible-travel")
    assert res_it.status_code == 401


def test_map_events_tenant_isolation_and_simulated_filter():
    token_a = make_token(USER_A, "alice@org-a.test", ORG_A)
    token_b = make_token(USER_B, "bob@org-b.test", ORG_B)

    evt_gen, _ = event_store.record_login_event(
        user_id=USER_A,
        user_email="alice@org-a.test",
        organization_id=ORG_A,
        ip_address="81.2.69.142",
        location={"city": "London", "country": "GB", "latitude": 51.5142, "longitude": -0.0931, "resolutionStatus": "resolved"},
        device={"browser": "Chrome", "os": "macOS", "deviceType": "desktop"},
        risk_score=10,
        severity="low",
        recommended_action="ALLOW",
        triggered_factors=[],
        triggered_reasons=[],
        explanation="Known trusted login",
        status="SUCCESS",
        is_simulated=False,
    )
    eid_a_gen = evt_gen["id"]
    evt_sim, _ = event_store.record_login_event(
        user_id=USER_A,
        user_email="alice@org-a.test",
        organization_id=ORG_A,
        ip_address="203.0.113.88",
        location={"city": "Tokyo", "country": "JP", "latitude": 35.6762, "longitude": 139.6503, "resolutionStatus": "simulated"},
        device={"browser": "Chrome", "os": "Windows", "deviceType": "desktop"},
        risk_score=95,
        severity="critical",
        recommended_action="BLOCK",
        triggered_factors=[{"id": "FACTOR-IP-VPN", "name": "VPN", "description": "VPN", "impactScore": 35, "category": "IP_REPUTATION"}],
        triggered_reasons=["VPN detected"],
        explanation="Simulated high-risk VPN login",
        status="BLOCKED",
        is_simulated=True,
    )
    eid_a_sim = evt_sim["id"]

    # Org A fetches all (including simulated)
    res_all = client.get(
        "/api/v1/risk/map/events?includeSimulated=true",
        headers={"Authorization": f"Bearer {token_a}", "X-Organization-Id": ORG_A},
    )
    assert res_all.status_code == 200
    ids_all = {e["id"] for e in res_all.json()["events"]}
    assert eid_a_gen in ids_all
    assert eid_a_sim in ids_all

    # Org A fetches genuine only
    res_gen = client.get(
        "/api/v1/risk/map/events?includeSimulated=false",
        headers={"Authorization": f"Bearer {token_a}", "X-Organization-Id": ORG_A},
    )
    assert res_gen.status_code == 200
    ids_gen = {e["id"] for e in res_gen.json()["events"]}
    assert eid_a_gen in ids_gen
    assert eid_a_sim not in ids_gen

    # Audit location endpoint: Org A allowed, Org B forbidden (403)
    res_loc_a = client.get(
        f"/api/v1/risk/events/{eid_a_gen}/location",
        headers={"Authorization": f"Bearer {token_a}", "X-Organization-Id": ORG_A},
    )
    assert res_loc_a.status_code == 200
    assert res_loc_a.json()["eventId"] == eid_a_gen

    res_loc_b = client.get(
        f"/api/v1/risk/events/{eid_a_gen}/location",
        headers={"Authorization": f"Bearer {token_b}", "X-Organization-Id": ORG_B},
    )
    assert res_loc_b.status_code == 403
