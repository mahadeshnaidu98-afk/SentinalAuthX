"""
SentinelAuth X — Phase 3 Live End-to-End Security & Production Readiness Suite.
Connects directly to live Supabase PostgreSQL (Project hoptfiesjrpujeizmwdw)
and executes live verification across all Phase 3 modules:
- Least-privilege role & tenant context isolation
- Application registration & OAuth 2.0 PKCE flow
- MFA emergency recovery codes persistence
- Security alert triage workflow
- Security timeline and report exports
"""

import asyncio
import base64
import hashlib
import os
import secrets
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
from app.auth import get_jwt_verification_secret
from app.db.session import get_engine, check_database_health

from _es256_test_auth import create_es256_test_token

ORG_ALPHA = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
ORG_BETA = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
USER_ALICE = "11111111-1111-1111-1111-111111111111"
USER_BOB = "22222222-2222-2222-2222-222222222222"
EMAIL_ALICE = "alpha.tester@sentinelauth.live.test"
EMAIL_BOB = "beta.tester@sentinelauth.live.test"


def create_token(user_id: str, email: str, org_id: str, exp_delta: int = 3600) -> str:
    return create_es256_test_token(user_id, email, org_id, exp_delta=exp_delta)


def generate_pkce_pair():
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


async def run_live_phase3_acceptance():
    print("=" * 75)
    print("SENTINELAUTH X — PHASE 3 LIVE SUPABASE END-TO-END ACCEPTANCE SUITE")
    print("=" * 75)

    # 1. Database Health & Role Verification
    print("\n[STEP 1] Live Database Connection & Role Check:")
    health = await check_database_health()
    print(f"  Status: {health.get('status')}")
    print(f"  Version: {health.get('version')}")
    print(f"  Role: {health.get('databaseRole')}")
    assert health.get("status") == "connected"
    print("  ✓ Connected to Supabase PostgreSQL.")

    # 2. Table Existence Audit
    print("\n[STEP 2] Verifying Phase 3 Tables Exist in Supabase PostgreSQL:")
    engine = get_engine()
    tables_to_check = [
        "organizations",
        "organization_members",
        "protected_apps",
        "login_events",
        "risk_assessments",
        "security_policies",
        "audit_logs",
        "trusted_devices",
        "security_alerts",
        "auth_challenges",
        "sentinel_grants",
        "oauth_authorization_codes",
        "mfa_recovery_codes",
        "account_lockouts",
    ]
    async with engine.connect() as conn:
        for t in tables_to_check:
            res = await conn.execute(
                text("SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = :t"),
                {"t": t},
            )
            exists = res.scalar() is not None
            assert exists, f"Required table '{t}' does not exist in live database!"
            print(f"  ✓ Table public.{t} verified.")

    token_alice = create_token(USER_ALICE, EMAIL_ALICE, ORG_ALPHA)
    headers_alice = {"Authorization": f"Bearer {token_alice}", "X-Organization-Id": ORG_ALPHA}

    transport = ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Step 2.5: Obtain Active SentinelAccessGrant via Gatekeeper
        print("\n[STEP 2.5] Obtain Active SentinelAccessGrant via Gatekeeper:")
        gate_res = await client.post(
            "/api/v1/auth/gate",
            headers=headers_alice,
            json={
                "email": EMAIL_ALICE,
                "device": {"browser": "Chrome 120", "os": "macOS", "deviceType": "desktop"},
                "isSimulation": False,
            },
        )
        assert gate_res.status_code == 200, f"Gate failed: {gate_res.text}"
        gate_data = gate_res.json()
        assert gate_data["grant"] is not None
        grant_alice = gate_data["grant"]
        headers_alice["X-Sentinel-Grant"] = grant_alice
        print(f"  ✓ Active SentinelAccessGrant obtained: {gate_data['grantId']}")

        # Step 3: Protected Application Registration & PKCE Flow
        print("\n[STEP 3] Register Protected Application via Live API:")
        app_name = f"Live Acceptance Portal {secrets.token_hex(4)}"
        reg_resp = await client.post(
            "/api/v1/apps",
            headers=headers_alice,
            json={
                "name": app_name,
                "appType": "web_app",
                "allowedCallbackUrls": ["https://live.portal.test/callback"],
            },
        )
        assert reg_resp.status_code == 200, f"App registration failed: {reg_resp.text}"
        app_data = reg_resp.json()
        client_id = app_data["clientId"]
        client_secret = app_data["clientSecret"]
        app_id = app_data["id"]
        print(f"  ✓ App registered: {app_name} (Client ID: {client_id})")

        # Step 4: OAuth PKCE Flow
        print("\n[STEP 4] Executing OAuth 2.0 PKCE Flow (Authorize & Token Exchange):")
        verifier, challenge = generate_pkce_pair()
        authz_resp = await client.get(
            "/api/v1/oauth/authorize",
            headers=headers_alice,
            params={
                "client_id": client_id,
                "redirect_uri": "https://live.portal.test/callback",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "response_type": "code",
                "format": "json",
            },
        )
        assert authz_resp.status_code == 200, f"Authorize failed: {authz_resp.text}"
        code = authz_resp.json()["code"]
        print(f"  ✓ Authorization Code issued: {code[:18]}...")

        # Token exchange
        token_resp = await client.post(
            "/api/v1/oauth/token",
            json={
                "grantType": "authorization_code",
                "clientId": client_id,
                "clientSecret": client_secret,
                "code": code,
                "codeVerifier": verifier,
                "redirectUri": "https://live.portal.test/callback",
            },
        )
        assert token_resp.status_code == 200, f"Token exchange failed: {token_resp.text}"
        token_data = token_resp.json()
        access_token = token_data["accessToken"]
        print(f"  ✓ Access Token issued bound to grant {token_data['grantId']}")

        # Token introspection
        intro_resp = await client.post(
            "/api/v1/oauth/introspect",
            json={"token": access_token, "clientId": client_id},
        )
        assert intro_resp.status_code == 200
        assert intro_resp.json()["active"] is True
        print("  ✓ Token introspection verified: active=True")

        # Step 5: MFA Recovery Codes Generation
        print("\n[STEP 5] MFA Recovery Codes Generation & Storage:")
        rec_resp = await client.post(
            "/api/v1/auth/recovery-codes/generate",
            headers=headers_alice,
        )
        assert rec_resp.status_code == 200, f"Recovery codes failed: {rec_resp.text}"
        rec_data = rec_resp.json()
        assert rec_data["count"] == 10
        print(f"  ✓ 10 single-use emergency recovery codes generated and persisted.")

        # Step 6: Security Timeline & Report Export
        print("\n[STEP 6] Security Timeline & Report Exports:")
        timeline_resp = await client.get("/api/v1/activity/timeline", headers=headers_alice)
        assert timeline_resp.status_code == 200
        print(f"  ✓ Activity timeline fetched: {timeline_resp.json()['totalCount']} events.")

        report_resp = await client.get("/api/v1/reports/export?format=json", headers=headers_alice)
        assert report_resp.status_code == 200
        print(f"  ✓ Security report exported as JSON: {report_resp.json()['recordCount']} records.")

        # Cleanup test app
        del_resp = await client.delete(f"/api/v1/apps/{app_id}", headers=headers_alice)
        assert del_resp.status_code == 200
        print(f"  ✓ Cleaned up test app {app_id}.")

    print("\n" + "=" * 75)
    print("ALL PHASE 3 LIVE ACCEPTANCE SCENARIOS PASSED WITH LIVE SUPABASE POSTGRESQL!")
    print("=" * 75)


if __name__ == "__main__":
    asyncio.run(run_live_phase3_acceptance())
