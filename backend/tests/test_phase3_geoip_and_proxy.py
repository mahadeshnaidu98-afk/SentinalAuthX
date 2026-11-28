"""
SentinelAuth X — Phase 3 Module B: Real GeoIP, Reverse-Proxy & Threat Reputation Tests
"""

import pytest
from app.services.location_service import (
    IPParser,
    IPReputationService,
    GeoIPService,
    LocationService,
)
from app.models import LocationModel


def test_ip_parser_valid_and_invalid():
    # Valid IPv4
    assert IPParser.parse_ip("192.0.2.1") is not None
    assert str(IPParser.parse_ip("192.0.2.1")) == "192.0.2.1"

    # Valid IPv6
    assert IPParser.parse_ip("2001:db8::1") is not None
    assert str(IPParser.parse_ip("2001:db8::1")) == "2001:db8::1"

    # IP with port
    assert str(IPParser.parse_ip("192.0.2.1:8080")) == "192.0.2.1"
    assert str(IPParser.parse_ip("[2001:db8::1]:443")) == "2001:db8::1"

    # Invalid IPs
    assert IPParser.parse_ip("invalid-ip") is None
    assert IPParser.parse_ip("999.999.999.999") is None
    assert IPParser.parse_ip("") is None
    assert IPParser.parse_ip(None) is None


def test_private_and_loopback_classification():
    # Loopback
    assert IPParser.is_private_or_loopback(IPParser.parse_ip("127.0.0.1")) is True
    assert IPParser.is_private_or_loopback(IPParser.parse_ip("::1")) is True

    # RFC 1918 Private
    assert IPParser.is_private_or_loopback(IPParser.parse_ip("10.0.0.5")) is True
    assert IPParser.is_private_or_loopback(IPParser.parse_ip("172.16.10.1")) is True
    assert IPParser.is_private_or_loopback(IPParser.parse_ip("192.168.1.100")) is True

    # Public
    assert IPParser.is_private_or_loopback(IPParser.parse_ip("8.8.8.8")) is False
    assert IPParser.is_private_or_loopback(IPParser.parse_ip("1.1.1.1")) is False
    assert IPParser.is_private_or_loopback(IPParser.parse_ip("2606:4700:4700::1111")) is False


def test_trusted_proxy_traversal():
    # Scenario A: Peer is an untrusted client attempting header spoofing
    # Untrusted client sends X-Forwarded-For: 8.8.8.8
    # System MUST ignore the spoofed header and return the untrusted peer IP
    untrusted_peer = "203.0.113.50"
    extracted = IPParser.extract_client_ip(
        remote_addr=untrusted_peer,
        headers={"x-forwarded-for": "8.8.8.8"},
    )
    assert extracted == "203.0.113.50"

    # Scenario B: Peer is a trusted reverse proxy (e.g. 10.0.1.1)
    # Originating client IP is 203.0.113.10
    extracted_via_proxy = IPParser.extract_client_ip(
        remote_addr="10.0.1.1",
        headers={"x-forwarded-for": "203.0.113.10, 10.0.1.1"},
    )
    assert extracted_via_proxy == "203.0.113.10"

    # Scenario C: Multi-hop proxy chain
    # Client -> Proxy 1 (untrusted) -> Proxy 2 (trusted 10.0.0.2) -> Gateway (trusted 127.0.0.1)
    extracted_chain = IPParser.extract_client_ip(
        remote_addr="127.0.0.1",
        headers={"x-forwarded-for": "198.51.100.99, 10.0.0.2"},
    )
    assert extracted_chain == "198.51.100.99"


def test_tor_and_vpn_reputation_detection():
    # Tor exit node subnet
    tor_ip = "185.220.101.5"
    assert IPReputationService.is_tor_exit_node(tor_ip) is True
    rep = IPReputationService.evaluate_reputation(tor_ip)
    assert rep["isTor"] is True
    assert "TOR_EXIT_NODE" in rep["threatCategories"]
    assert rep["threatScore"] >= 45

    # Known VPN subnet
    vpn_ip = "198.51.100.55"
    assert IPReputationService.is_vpn_or_datacenter(vpn_ip) is True
    rep_vpn = IPReputationService.evaluate_reputation(vpn_ip)
    assert rep_vpn["isVpn"] is True
    assert "ANONYMOUS_PROXY_OR_VPN" in rep_vpn["threatCategories"]
    assert rep_vpn["threatScore"] >= 35

    # Clean public IP
    clean_ip = "8.8.8.8"
    assert IPReputationService.is_tor_exit_node(clean_ip) is False
    rep_clean = IPReputationService.evaluate_reputation(clean_ip)
    assert rep_clean["isTor"] is False
    assert rep_clean["threatScore"] == 0


def test_geoip_offline_resilience_and_no_fabrication():
    # Unknown public routable IP without provider should return Unknown without fabricated coordinates
    unknown_ip = "93.184.216.34"
    loc = GeoIPService.resolve_location(unknown_ip)
    assert loc.city == "Unknown"
    assert loc.country == "Unknown"
    assert loc.latitude is None
    assert loc.longitude is None


def test_impossible_travel_detection():
    last_event = {
        "latitude": 37.5665,
        "longitude": 126.9780,
        "timestamp": "2026-11-25T12:00:00+00:00",
    }
    # 1. Normal velocity: Seoul to Incheon (30 km in 1 hour = 30 km/h)
    is_imp, dist, vel = LocationService.check_impossible_travel(
        last_event=last_event,
        current_lat=37.4563,
        current_lon=126.7052,
        current_time=pytest.importorskip("datetime").datetime.fromisoformat("2026-11-25T13:00:00+00:00"),
    )
    assert is_imp is False

    # 2. Impossible velocity: Seoul to London (8,800 km in 5 minutes = >100,000 km/h)
    is_imp2, dist2, vel2 = LocationService.check_impossible_travel(
        last_event=last_event,
        current_lat=51.5074,
        current_lon=-0.1278,
        current_time=pytest.importorskip("datetime").datetime.fromisoformat("2026-11-25T12:05:00+00:00"),
    )
    assert is_imp2 is True
    assert dist2 > 8000
    assert vel2 > 900
