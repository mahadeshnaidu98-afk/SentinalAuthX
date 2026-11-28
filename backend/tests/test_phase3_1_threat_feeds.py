"""
SentinelAuth X — Phase 3.1 Step 5: Threat Intelligence Feed Tests.

Covers:
1. Tor exit node detection (IPv4, IPv6, CIDR subnets)
2. VPN/proxy detection when a configured feed is loaded
3. Malformed CIDR / IP entry rejection without crashing
4. Feed timeout handling
5. HTTP failure handling (non-200 / network error)
6. Stale-feed detection (REPUTATION_FEED_MAX_STALE_SECONDS)
7. Last-known-good feed retention on refresh failure
8. Refresh recovery after transient failure
9. No fabricated reputation data for unlisted public IPs
10. Risk engine integration preserving existing thresholds & enforcement
"""

import socket
import urllib.error
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from app.models import RiskEvaluationRequest
from app.risk_engine import evaluate_login_risk
from app.services.location_service import IPReputationService


@pytest.fixture(autouse=True)
def clean_reputation_feeds():
    IPReputationService.reset_feeds()
    yield
    IPReputationService.reset_feeds()


def test_tor_exit_node_detection_ipv4_ipv6_and_cidr(monkeypatch):
    monkeypatch.delenv("TOR_EXIT_FEED_URL", raising=False)
    monkeypatch.delenv("TOR_EXIT_FEED_PATH", raising=False)

    meta = IPReputationService.load_feed_lines(
        [
            "# Official Tor exit list sample",
            "171.25.193.25",
            "2a0b:f4c2:2::1",
            "192.42.116.0/24",
        ],
        feed_type="tor",
        source="https://check.torproject.org/torbulkexitlist",
    )
    assert meta["entryCount"] == 3
    assert meta["rejectedEntries"] == 0
    assert IPReputationService.is_tor_exit_node("171.25.193.25") is True
    assert IPReputationService.is_tor_exit_node("2a0b:f4c2:2::1") is True
    assert IPReputationService.is_tor_exit_node("192.42.116.44") is True
    assert IPReputationService.is_tor_exit_node("93.184.216.34") is False


def test_vpn_feed_detection_when_configured(monkeypatch):
    monkeypatch.delenv("VPN_FEED_URL", raising=False)
    monkeypatch.delenv("VPN_FEED_PATH", raising=False)

    meta = IPReputationService.load_feed_lines(
        [
            "45.134.140.0/24,commercial_vpn",
            "2001:db8:cafe::10",
        ],
        feed_type="vpn",
        source="/tmp/custom_vpn_feed.txt",
    )
    assert meta["entryCount"] == 2
    assert IPReputationService.is_vpn_or_datacenter("45.134.140.99") is True
    assert IPReputationService.is_vpn_or_datacenter("2001:db8:cafe::10") is True
    assert IPReputationService.is_vpn_or_datacenter("93.184.216.34") is False


def test_malformed_cidr_and_ip_rejection():
    meta = IPReputationService.load_feed_lines(
        [
            "# Comment line",
            "",
            "171.25.193.25",
            "999.999.999.999",
            "not-an-ip/24",
            "10.0.0.0/99",
            "198.51.100.0/24 # inline comment",
        ],
        feed_type="tor",
        source="malformed_test",
    )
    assert meta["entryCount"] == 2
    assert meta["rejectedEntries"] == 3
    assert IPReputationService.is_tor_exit_node("171.25.193.25") is True


def test_feed_timeout_handling(monkeypatch):
    monkeypatch.setenv("TOR_EXIT_FEED_URL", "https://check.torproject.org/torbulkexitlist")
    with patch("urllib.request.urlopen", side_effect=socket.timeout("timed out")):
        health = IPReputationService.refresh_reputation_feeds(force=True)
    assert health["torFeed"]["lastError"] == "TimeoutError"
    assert health["torFeed"]["entryCount"] == 0


def test_feed_http_failure_handling(monkeypatch):
    monkeypatch.setenv("TOR_EXIT_FEED_URL", "https://check.torproject.org/torbulkexitlist")
    mock_resp = MagicMock()
    mock_resp.status = 503
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        health = IPReputationService.refresh_reputation_feeds(force=True)
    assert health["torFeed"]["lastError"] == "RuntimeError"

    with patch(
        "urllib.request.urlopen",
        side_effect=urllib.error.URLError("DNS resolution failed"),
    ):
        health2 = IPReputationService.refresh_reputation_feeds(force=True)
    assert health2["torFeed"]["lastError"] == "URLError"


def test_stale_feed_detection(monkeypatch):
    monkeypatch.setenv("REPUTATION_FEED_MAX_STALE_SECONDS", "3600")
    old_time = datetime.now(timezone.utc) - timedelta(hours=3)
    IPReputationService.load_feed_lines(
        ["171.25.193.25"],
        feed_type="tor",
        source="stale_test",
        updated_at=old_time,
    )
    health = IPReputationService.get_feed_health()
    assert health["torFeed"]["isStale"] is True
    assert health["anyStale"] is True

    rep = IPReputationService.evaluate_reputation("171.25.193.25")
    assert rep["feedStatus"] == "stale"
    assert rep["feedStale"] is True


def test_last_known_good_retention_and_recovery(monkeypatch):
    monkeypatch.setenv("TOR_EXIT_FEED_URL", "https://check.torproject.org/torbulkexitlist")
    monkeypatch.setenv("REPUTATION_FEED_TTL_SECONDS", "0")

    # 1. Initial successful load
    good_resp = MagicMock()
    good_resp.status = 200
    good_resp.read.return_value = b"171.25.193.25\n80.67.167.81\n"
    good_resp.__enter__.return_value = good_resp

    with patch("urllib.request.urlopen", return_value=good_resp):
        h1 = IPReputationService.refresh_reputation_feeds(force=True)
    assert h1["torFeed"]["entryCount"] == 2
    assert h1["torFeed"]["lastError"] is None

    # 2. Transient outage -> retains previously validated entries
    with patch("urllib.request.urlopen", side_effect=RuntimeError("upstream 502")):
        h2 = IPReputationService.refresh_reputation_feeds(force=True)
    assert h2["torFeed"]["lastError"] == "RuntimeError"
    assert h2["torFeed"]["entryCount"] == 2
    assert IPReputationService.is_tor_exit_node("171.25.193.25") is True

    # 3. Refresh recovery -> updates entries and clears lastError
    recovered_resp = MagicMock()
    recovered_resp.status = 200
    recovered_resp.read.return_value = b"109.70.100.4\n109.70.100.6\n109.70.100.7\n"
    recovered_resp.__enter__.return_value = recovered_resp

    with patch("urllib.request.urlopen", return_value=recovered_resp):
        h3 = IPReputationService.refresh_reputation_feeds(force=True)
    assert h3["torFeed"]["lastError"] is None
    assert h3["torFeed"]["entryCount"] == 3
    assert IPReputationService.is_tor_exit_node("109.70.100.4") is True


def test_no_fabricated_reputation_data():
    rep = IPReputationService.evaluate_reputation("93.184.216.34")
    assert rep["isTor"] is False
    assert rep["isVpn"] is False
    assert rep["threatScore"] == 0
    assert rep["threatCategories"] == []
    assert rep["feedStatus"] == "static_baseline"


def test_risk_engine_receives_tor_signal_unchanged_thresholds():
    IPReputationService.load_feed_lines(
        ["171.25.193.25"],
        feed_type="tor",
        source="https://check.torproject.org/torbulkexitlist",
    )
    req = RiskEvaluationRequest(
        userEmail="operator@sentinelauth.io",
        ipAddress="171.25.193.25",
        isKnownDevice=True,
        isVpnOrTor=False,
        failedAttempts=0,
    )
    res = evaluate_login_risk(req, policy={"enforcement_mode": "ENFORCE"})
    factor_ids = {f.id for f in res.triggeredFactors}
    assert "FACTOR-IP-TOR" in factor_ids
    assert "FACTOR-IP-VPN" in factor_ids
    # Base (10) + VPN (35) + TOR (45) = 90 -> critical -> BLOCK
    assert res.riskScore == 90
    assert res.severity == "critical"
    assert res.recommendedAction == "BLOCK"
