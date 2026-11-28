"""
SentinelAuth X — Phase 3.1 Step 5: Live Threat Intelligence Feed Verification.

Validates live Tor Project exit-list integration against:
  https://check.torproject.org/torbulkexitlist
and checks FastAPI /health, risk engine integration, and VPN feed status.
"""

import asyncio
import os
import sys
import time
from pathlib import Path
import jwt

backend_dir = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(backend_dir))

env_path = backend_dir / ".env"
if env_path.is_file():
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ[k.strip()] = v.strip().strip('"').strip("'")

from httpx import ASGITransport, AsyncClient
from app.main import app as production_app
from app.services.location_service import IPReputationService
from _es256_test_auth import create_es256_test_token

ORG_ALPHA = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
USER_ALICE = "11111111-1111-1111-1111-111111111111"
EMAIL_ALICE = "alpha.tester@sentinelauth.live.test"


def make_auth_headers() -> dict:
    token = create_es256_test_token(USER_ALICE, EMAIL_ALICE, ORG_ALPHA)
    return {"Authorization": f"Bearer {token}"}


async def run_live_threat_feed_verification():
    print("=================================================================")
    print("SENTINELAUTH X — PHASE 3.1 STEP 5: LIVE THREAT FEED VERIFICATION")
    print("=================================================================")

    tor_url = os.getenv("TOR_EXIT_FEED_URL", "")
    print(f"  Configured TOR_EXIT_FEED_URL: {tor_url}")
    assert tor_url == "https://check.torproject.org/torbulkexitlist", (
        f"Expected official Tor exit list URL, got {tor_url!r}"
    )

    print("\n[TEST 1] Refreshing live Tor exit list from torproject.org...")
    health = IPReputationService.refresh_reputation_feeds(force=True)
    tor_meta = health["torFeed"]
    vpn_meta = health["vpnFeed"]
    print(f"  Tor Feed Source: {tor_meta['source']}")
    print(f"  Tor Entry Count: {tor_meta['entryCount']}")
    print(f"  Tor Rejected Entries: {tor_meta['rejectedEntries']}")
    print(f"  Tor Last Updated: {tor_meta['lastUpdatedAt']}")
    print(f"  Tor Last Error: {tor_meta['lastError']}")
    print(f"  Tor Is Stale: {tor_meta['isStale']}")
    print(f"  VPN Feed Source: {vpn_meta['source']} (pending external paid/credentialed feed)")

    assert tor_meta["lastError"] is None, f"Tor feed fetch failed: {tor_meta['lastError']}"
    assert tor_meta["entryCount"] >= 500, f"Expected >=500 Tor exit nodes, got {tor_meta['entryCount']}"
    assert tor_meta["isStale"] is False
    assert vpn_meta["source"] == "static_baseline"
    print("  -> TEST 1 PASSED: Live Tor bulk exit list downloaded and parsed cleanly.")

    sample_tor_ip = next(iter(IPReputationService._tor_exit_ips))
    print(f"\n[TEST 2] Verifying classification & /health reporting (sample Tor exit IP: {sample_tor_ip})...")
    rep = IPReputationService.evaluate_reputation(sample_tor_ip)
    assert rep["isTor"] is True
    assert "TOR_EXIT_NODE" in rep["threatCategories"]
    assert rep["feedStatus"] == "fresh"

    rep_clean = IPReputationService.evaluate_reputation("93.184.216.34")
    assert rep_clean["isTor"] is False
    assert rep_clean["threatScore"] == 0

    async with AsyncClient(
        transport=ASGITransport(app=production_app),
        base_url="https://sentinelauth.test",
    ) as client:
        resp = await client.get("/health")
        assert resp.status_code == 200
        hdata = resp.json()
        feeds = hdata.get("geoip", {}).get("reputationFeeds", {})
        assert feeds.get("torFeed", {}).get("entryCount", 0) >= 500
        assert feeds.get("anyStale") is False
        print("  -> TEST 2 PASSED: /health reports live Tor feed freshness and entry count.")

        print("\n[TEST 3] Verifying live /api/v1/risk/evaluate blocks live Tor exit IP...")
        eval_res = await client.post(
            "/api/v1/risk/evaluate",
            headers=make_auth_headers(),
            json={
                "userEmail": EMAIL_ALICE,
                "ipAddress": sample_tor_ip,
                "isKnownDevice": True,
                "failedAttempts": 0,
                "isVpnOrTor": False,
            },
        )
        assert eval_res.status_code == 200, f"Risk eval failed: {eval_res.text}"
        edata = eval_res.json()
        factor_ids = [f.get("id") for f in edata.get("triggeredFactors", [])]
        print(f"  Risk Score: {edata.get('riskScore')}, Action: {edata.get('recommendedAction')}, Factors: {factor_ids}")
        assert "FACTOR-IP-TOR" in factor_ids
        assert "FACTOR-IP-VPN" in factor_ids
        assert edata.get("riskScore") >= 90
        assert edata.get("recommendedAction") == "BLOCK"
        print("  -> TEST 3 PASSED: Live Tor exit IP triggers FACTOR-IP-TOR and BLOCK posture.")

    print("\n=================================================================")
    print("ALL LIVE THREAT FEED ACCEPTANCE SCENARIOS PASSED!")
    print("=================================================================")


if __name__ == "__main__":
    asyncio.run(run_live_threat_feed_verification())
