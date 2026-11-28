"""
SentinelAuth X — Phase 2.5 Live End-to-End Security Acceptance Suite

Tests the Active Authentication Gatekeeper and Access Enforcement layer
directly against live Supabase PostgreSQL (Project hoptfiesjrpujeizmwdw)
using native async HTTP client to ensure single event-loop execution.
"""

import asyncio
import os
import sys
import time
from pathlib import Path

# Load backend environment
backend_env = Path(__file__).resolve().parent.parent / "backend" / ".env"
if backend_env.is_file():
    for line in backend_env.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ[k.strip()] = v.strip().strip('"').strip("'")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

import jwt
import httpx
from httpx import ASGITransport
from sqlalchemy import text
from app.main import app
from app.services.totp_service import TOTPService
from app.db.session import get_engine, get_session_factory, set_session_tenant_context, check_database_health
from _es256_test_auth import create_es256_test_token

ORG_ALPHA = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
ORG_BETA = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
USER_ALICE = "11111111-1111-1111-1111-111111111111"
USER_BOB = "22222222-2222-2222-2222-222222222222"
EMAIL_ALICE = "alpha.tester@sentinelauth.live.test"
EMAIL_BOB = "beta.tester@sentinelauth.live.test"


def create_token(user_id: str, email: str, org_id: str, exp_delta: int = 3600) -> str:
    return create_es256_test_token(user_id, email, org_id, exp_delta=exp_delta)


async def run_live_tests():
    print("=" * 75)
    print("SENTINELAUTH X — LIVE SUPABASE PHASE 2.5 ACCEPTANCE TEST SUITE")
    print("=" * 75)

    # 1. Database Connectivity Verification
    health = await check_database_health()
    print("\n[STEP 1] Database Health Verification:")
    print(f"  Status: {health.get('status')}")
    print(f"  PostgreSQL Version: {health.get('version')}")
    print(f"  Database Role: {health.get('databaseRole')}")
    assert health.get("status") == "connected", f"Database not connected: {health}"
    print("  ✓ Live Supabase PostgreSQL connected successfully.")

    token_alice = create_token(USER_ALICE, EMAIL_ALICE, ORG_ALPHA)
    token_bob = create_token(USER_BOB, EMAIL_BOB, ORG_BETA)

    transport = ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # ------------------------------------------------------------------------
        # Scenario 1: Low-Risk Login -> Approved -> Grant Issued -> Protected Access
        # ------------------------------------------------------------------------
        print("\n[SCENARIO 1] Baseline Low-Risk Login Approval & Grant Issuance:")
        payload_clean = {
            "email": EMAIL_ALICE,
            "device": {"browser": "Chrome 120", "os": "macOS", "deviceType": "desktop"},
            "isSimulation": False,
        }
        res1 = await client.post(
            "/api/v1/auth/gate",
            json=payload_clean,
            headers={"Authorization": f"Bearer {token_alice}", "X-Organization-Id": ORG_ALPHA},
        )
        assert res1.status_code == 200, f"Expected 200, got {res1.status_code}: {res1.text}"
        data1 = res1.json()
        assert data1["status"] == "APPROVED"
        assert data1["code"] == "ACCESS_GRANTED"
        assert data1["recommendedAction"] in ("ALLOW", "FLAG_FOR_REVIEW")
        assert data1["grant"] is not None
        grant1 = data1["grant"]
        grant_id1 = data1["grantId"]
        print(f"  ✓ Gate decision: {data1['status']} ({data1['recommendedAction']})")
        print(f"  ✓ Grant issued: ID {grant_id1[:8]}... (Signature verified)")

        # Access protected policies with valid grant
        pol_res = await client.get(
            "/api/v1/policies",
            headers={
                "Authorization": f"Bearer {token_alice}",
                "X-Organization-Id": ORG_ALPHA,
                "X-Sentinel-Grant": grant1,
            },
        )
        assert pol_res.status_code == 200, f"Expected 200, got {pol_res.status_code}: {pol_res.text}"
        print("  ✓ Protected endpoint (/api/v1/policies) successfully accessed with grant.")

        # ------------------------------------------------------------------------
        # Scenario 2: Medium-Risk Login -> Genuine Step-Up TOTP Challenge & Verify
        # ------------------------------------------------------------------------
        print("\n[SCENARIO 2] Medium-Risk Step-Up Challenge (RFC 6238 TOTP):")
        # Align simulation location with Bob's last persisted event to avoid artificial cross-test impossible travel anomalies
        factory = get_session_factory()
        async with factory() as session:
            await set_session_tenant_context(session, USER_BOB, ORG_BETA)
            from app.repositories.login_event_repository import LoginEventRepository
            last_bob = await LoginEventRepository.get_last_event_for_user(session, EMAIL_BOB, ORG_BETA)

        sim_city = (last_bob and last_bob.get("city")) or "London"
        sim_country = "UNITED KINGDOM" if sim_city == "London" else "US"
        sim_lat = float(last_bob["latitude"]) if (last_bob and last_bob.get("latitude")) else 51.5142
        sim_lon = float(last_bob["longitude"]) if (last_bob and last_bob.get("longitude")) else -0.0931

        payload_med = {
            "email": EMAIL_BOB,
            "device": {"browser": "Chrome 120", "os": "macOS", "deviceType": "desktop"},
            "isSimulation": True,
            "simulationIp": "198.51.100.55",
            "simulationLocation": {"city": sim_city, "country": sim_country, "latitude": sim_lat, "longitude": sim_lon},
        }
        res2 = await client.post(
            "/api/v1/auth/gate",
            json=payload_med,
            headers={"Authorization": f"Bearer {token_bob}", "X-Organization-Id": ORG_BETA},
        )
        assert res2.status_code == 200, f"Expected 200, got {res2.status_code}: {res2.text}"
        data2 = res2.json()
        assert data2["status"] == "CHALLENGE_REQUIRED"
        assert data2["code"] == "MFA_REQUIRED"
        assert data2["recommendedAction"] == "STEP_UP_CHALLENGE"
        assert data2["grant"] is None
        challenge_id = data2["challengeId"]
        qr_secret = data2["qrSecret"]
        print(f"  ✓ Step-up required: Challenge ID {challenge_id[:8]}... Type: {data2['challengeType']}")

        # Verify in DB that challenge is unconsumed
        factory = get_session_factory()
        async with factory() as session:
            await set_session_tenant_context(session, USER_BOB, ORG_BETA)
            row = (await session.execute(
                text("SELECT is_verified, is_consumed, attempts FROM public.auth_challenges WHERE id = :cid"),
                {"cid": challenge_id}
            )).fetchone()
            assert row is not None
            assert row[0] is False  # is_verified
            assert row[1] is False  # is_consumed
        print("  ✓ PostgreSQL confirmed challenge row created with is_consumed=False.")

        # Generate genuine TOTP code
        totp_code = TOTPService.generate_totp_code(qr_secret)
        verify_res = await client.post(
            "/api/v1/auth/challenge/verify",
            json={"challengeId": challenge_id, "code": totp_code},
            headers={"Authorization": f"Bearer {token_bob}", "X-Organization-Id": ORG_BETA},
        )
        assert verify_res.status_code == 200, f"Expected 200, got {verify_res.status_code}: {verify_res.text}"
        vdata = verify_res.json()
        assert vdata["status"] == "APPROVED"
        assert vdata["grant"] is not None
        grant_mfa = vdata["grant"]
        print("  ✓ TOTP verification succeeded. Grant issued to user.")

        # Confirm challenge is marked consumed in PostgreSQL
        async with factory() as session:
            await set_session_tenant_context(session, USER_BOB, ORG_BETA)
            row = (await session.execute(
                text("SELECT is_verified, is_consumed FROM public.auth_challenges WHERE id = :cid"),
                {"cid": challenge_id}
            )).fetchone()
            assert row[0] is True  # is_verified
            assert row[1] is True  # is_consumed
        print("  ✓ PostgreSQL confirmed challenge row updated to is_consumed=True.")

        # Access protected endpoint with new MFA-verified grant
        mfa_access = await client.get(
            "/api/v1/activity/metrics",
            headers={
                "Authorization": f"Bearer {token_bob}",
                "X-Organization-Id": ORG_BETA,
                "X-Sentinel-Grant": grant_mfa,
            },
        )
        assert mfa_access.status_code == 200
        print("  ✓ Protected endpoint (/api/v1/activity/metrics) accessed with MFA grant.")

        # Replay attack on consumed challenge MUST fail
        replay_res = await client.post(
            "/api/v1/auth/challenge/verify",
            json={"challengeId": challenge_id, "code": totp_code},
            headers={"Authorization": f"Bearer {token_bob}", "X-Organization-Id": ORG_BETA},
        )
        assert replay_res.status_code == 403
        print("  ✓ Challenge replay attack strictly blocked with 403 Forbidden.")

        # ------------------------------------------------------------------------
        # Scenario 3: Critical-Risk Login (TOR Exit Node) -> Hard BLOCK
        # ------------------------------------------------------------------------
        print("\n[SCENARIO 3] Critical-Risk Login (TOR Exit Node) Block Enforcement:")
        payload_tor = {
            "email": EMAIL_ALICE,
            "device": {"browser": "TorBrowser", "os": "Linux", "deviceType": "desktop"},
            "isSimulation": True,
            "simulationIp": "185.220.101.5",
        }
        res3 = await client.post(
            "/api/v1/auth/gate",
            json=payload_tor,
            headers={"Authorization": f"Bearer {token_alice}", "X-Organization-Id": ORG_ALPHA},
        )
        assert res3.status_code == 403
        err_detail = res3.json().get("detail", {})
        assert err_detail.get("status") == "BLOCKED"
        assert err_detail.get("recommendedAction") == "BLOCK"
        print("  ✓ Gate rejected TOR login attempt with 403 Forbidden.")

        # Check PostgreSQL telemetry table for BLOCKED record
        async with factory() as session:
            await set_session_tenant_context(session, USER_ALICE, ORG_ALPHA)
            evt_row = (await session.execute(
                text("SELECT status, ip_address FROM public.login_events WHERE user_email = :email AND status = 'BLOCKED' ORDER BY timestamp DESC LIMIT 1"),
                {"email": EMAIL_ALICE}
            )).fetchone()
            assert evt_row is not None
            assert evt_row[0] == "BLOCKED"
        print("  ✓ PostgreSQL confirmed login_events logged status='BLOCKED'.")

        # ------------------------------------------------------------------------
        # Scenario 4: Direct Backend API Request Without Grant
        # ------------------------------------------------------------------------
        print("\n[SCENARIO 4] Direct API Request Without Grant (Enforcement Check):")
        unauth_pol = await client.get(
            "/api/v1/policies",
            headers={"Authorization": f"Bearer {token_alice}", "X-Organization-Id": ORG_ALPHA},
        )
        assert unauth_pol.status_code == 403
        assert "grant" in unauth_pol.json().get("detail", "").lower()
        print("  ✓ Direct API call without X-Sentinel-Grant rejected with 403 Forbidden.")

        # ------------------------------------------------------------------------
        # Scenario 5: Cryptographically Forged / Tampered Grant
        # ------------------------------------------------------------------------
        print("\n[SCENARIO 5] Cryptographically Tampered Grant Rejection:")
        tampered_grant = grant1[:-6] + "999999"
        tamper_res = await client.get(
            "/api/v1/policies",
            headers={
                "Authorization": f"Bearer {token_alice}",
                "X-Organization-Id": ORG_ALPHA,
                "X-Sentinel-Grant": tampered_grant,
            },
        )
        assert tamper_res.status_code == 403
        print("  ✓ Tampered HMAC signature rejected with 403 Forbidden.")

        # ------------------------------------------------------------------------
        # Scenario 6: Session Binding Protection (Refreshed Supabase Token)
        # ------------------------------------------------------------------------
        print("\n[SCENARIO 6] Session Binding Protection (Refreshed Token Attack):")
        token_refreshed = create_token(USER_ALICE, EMAIL_ALICE, ORG_ALPHA, exp_delta=7200)
        # Using grant1 (bound to token_alice) with token_refreshed
        mismatch_sess = await client.get(
            "/api/v1/policies",
            headers={
                "Authorization": f"Bearer {token_refreshed}",
                "X-Organization-Id": ORG_ALPHA,
                "X-Sentinel-Grant": grant1,
            },
        )
        assert mismatch_sess.status_code == 403
        assert "session" in mismatch_sess.json().get("detail", "").lower()
        print("  ✓ Session binding mismatch rejected with 403 Forbidden.")

        # ------------------------------------------------------------------------
        # Scenario 7: Cross-Tenant Isolation
        # ------------------------------------------------------------------------
        print("\n[SCENARIO 7] Cross-Tenant Isolation (Alpha Grant vs Beta Resource):")
        cross_tenant = await client.get(
            "/api/v1/policies",
            headers={
                "Authorization": f"Bearer {token_alice}",
                "X-Organization-Id": ORG_BETA,
                "X-Sentinel-Grant": grant1,
            },
        )
        assert cross_tenant.status_code == 403
        print("  ✓ Cross-tenant request rejected with 403 Forbidden.")

        # ------------------------------------------------------------------------
        # Scenario 8: Cross-User Grant Theft
        # ------------------------------------------------------------------------
        print("\n[SCENARIO 8] Cross-User Grant Theft (Bob using Alice's Grant):")
        cross_user = await client.get(
            "/api/v1/policies",
            headers={
                "Authorization": f"Bearer {token_bob}",
                "X-Organization-Id": ORG_ALPHA,
                "X-Sentinel-Grant": grant1,
            },
        )
        assert cross_user.status_code == 403
        print("  ✓ Cross-user stolen grant rejected with 403 Forbidden.")

        # ------------------------------------------------------------------------
        # Scenario 9: Active Session & Grant Revocation Lifecycle
        # ------------------------------------------------------------------------
        print("\n[SCENARIO 9] Active Session Revocation Lifecycle:")
        revoke_res = await client.post(
            "/api/v1/auth/session/revoke",
            json={"grantId": grant_id1},
            headers={"Authorization": f"Bearer {token_alice}", "X-Organization-Id": ORG_ALPHA},
        )
        assert revoke_res.status_code == 200
        assert revoke_res.json()["status"] == "revoked"
        print(f"  ✓ Grant {grant_id1[:8]}... revoked via API.")

        # Subsequent request with revoked grant MUST fail
        after_revoke = await client.get(
            "/api/v1/policies",
            headers={
                "Authorization": f"Bearer {token_alice}",
                "X-Organization-Id": ORG_ALPHA,
                "X-Sentinel-Grant": grant1,
            },
        )
        assert after_revoke.status_code == 403
        assert "revoked" in after_revoke.json().get("detail", "").lower()
        print("  ✓ Subsequent call with revoked grant rejected with 403 Forbidden.")

    print("\n" + "=" * 75)
    print("ALL 9 LIVE ACCEPTANCE SCENARIOS PASSED AGAINST SUPABASE POSTGRESQL!")
    print("=" * 75)


if __name__ == "__main__":
    asyncio.run(run_live_tests())
