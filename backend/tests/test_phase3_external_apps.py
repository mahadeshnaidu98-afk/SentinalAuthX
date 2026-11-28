"""
SentinelAuth X — Phase 3 Test Suite: External Application Integration & OAuth 2.0 PKCE.
Tests RFC 7636 PKCE Authorization Code flow, client app registration, token introspection,
and replay protection.
"""

import time
import base64
import hashlib
import secrets
import pytest
from httpx import AsyncClient, ASGITransport
from app.main import app
from app.auth import DEFAULT_DEV_JWT_SECRET
import jwt


def generate_dev_jwt(user_id: str, email: str, org_id: str) -> str:
    payload = {
        "sub": user_id,
        "email": email,
        "aud": "authenticated",
        "role": "authenticated",
        "organization_id": org_id,
        "exp": int(time.time()) + 3600,
        "app_metadata": {"organization_id": org_id},
    }
    return jwt.encode(payload, DEFAULT_DEV_JWT_SECRET, algorithm="HS256")


def generate_pkce_pair():
    """Generates a high-entropy code_verifier and corresponding S256 code_challenge."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


@pytest.mark.asyncio
async def test_app_registration_and_listing():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        org_id = "test-org-alpha"
        token = generate_dev_jwt("alice", "alice@test.com", org_id)
        headers = {"Authorization": f"Bearer {token}", "X-Organization-Id": org_id}

        # 1. Register App
        resp = await client.post(
            "/api/v1/apps",
            headers=headers,
            json={
                "name": "Acme Employee Portal",
                "appType": "internal_portal",
                "allowedCallbackUrls": ["https://portal.acme.test/oauth/callback"],
                "metadata": {"department": "Engineering"},
            },
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["name"] == "Acme Employee Portal"
        assert data["clientId"].startswith("sentinel_app_")
        assert "clientSecret" in data
        assert data["allowedCallbackUrls"] == ["https://portal.acme.test/oauth/callback"]
        app_id = data["id"]
        client_id = data["clientId"]

        # 2. List Apps
        resp_list = await client.get("/api/v1/apps", headers=headers)
        assert resp_list.status_code == 200
        list_data = resp_list.json()
        assert list_data["total"] >= 1
        assert any(a["clientId"] == client_id for a in list_data["items"])

        # 3. Delete App
        resp_del = await client.delete(f"/api/v1/apps/{app_id}", headers=headers)
        assert resp_del.status_code == 200
        assert resp_del.json()["status"] == "deleted"


@pytest.mark.asyncio
async def test_oauth_pkce_flow_complete_success():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        org_id = "test-org-alpha"
        token = generate_dev_jwt("alice", "alice@test.com", org_id)
        headers = {"Authorization": f"Bearer {token}", "X-Organization-Id": org_id}

        # 1. Register client app
        reg_resp = await client.post(
            "/api/v1/apps",
            headers=headers,
            json={
                "name": "Meridian Faculty Portal",
                "appType": "web_app",
                "allowedCallbackUrls": ["https://faculty.meridian.edu/callback"],
            },
        )
        assert reg_resp.status_code == 200
        app_data = reg_resp.json()
        client_id = app_data["clientId"]
        client_secret = app_data["clientSecret"]

        # 2. PKCE Authorization request
        verifier, challenge = generate_pkce_pair()
        authz_resp = await client.get(
            "/api/v1/oauth/authorize",
            headers=headers,
            params={
                "client_id": client_id,
                "redirect_uri": "https://faculty.meridian.edu/callback",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "response_type": "code",
                "state": "random-state-12345",
                "format": "json",
            },
        )
        assert authz_resp.status_code == 200, authz_resp.text
        authz_data = authz_resp.json()
        assert "code" in authz_data
        code = authz_data["code"]
        assert authz_data["state"] == "random-state-12345"

        # 3. Token Exchange with correct PKCE verifier
        token_resp = await client.post(
            "/api/v1/oauth/token",
            json={
                "grantType": "authorization_code",
                "clientId": client_id,
                "clientSecret": client_secret,
                "code": code,
                "codeVerifier": verifier,
                "redirectUri": "https://faculty.meridian.edu/callback",
            },
        )
        assert token_resp.status_code == 200, token_resp.text
        token_data = token_resp.json()
        assert "accessToken" in token_data
        assert token_data["tokenType"] == "Bearer"
        assert token_data["user"]["email"] == "alice@test.com"
        access_token = token_data["accessToken"]

        # 4. Token Introspection
        intro_resp = await client.post(
            "/api/v1/oauth/introspect",
            json={"token": access_token, "clientId": client_id},
        )
        assert intro_resp.status_code == 200
        intro_data = intro_resp.json()
        assert intro_data["active"] is True
        assert intro_data["userEmail"] == "alice@test.com"
        assert intro_data["organizationId"] == org_id


@pytest.mark.asyncio
async def test_oauth_pkce_invalid_verifier_rejected():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        org_id = "test-org-alpha"
        token = generate_dev_jwt("alice", "alice@test.com", org_id)
        headers = {"Authorization": f"Bearer {token}", "X-Organization-Id": org_id}

        reg_resp = await client.post(
            "/api/v1/apps",
            headers=headers,
            json={
                "name": "SecOps Dashboard",
                "allowedCallbackUrls": ["https://secops.test/cb"],
            },
        )
        client_id = reg_resp.json()["clientId"]
        client_secret = reg_resp.json()["clientSecret"]

        _, challenge = generate_pkce_pair()
        authz_resp = await client.get(
            "/api/v1/oauth/authorize",
            headers=headers,
            params={
                "client_id": client_id,
                "redirect_uri": "https://secops.test/cb",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "response_type": "code",
                "format": "json",
            },
        )
        code = authz_resp.json()["code"]

        # Exchange with wrong verifier
        bad_verifier = secrets.token_urlsafe(64)
        bad_token_resp = await client.post(
            "/api/v1/oauth/token",
            json={
                "grantType": "authorization_code",
                "clientId": client_id,
                "clientSecret": client_secret,
                "code": code,
                "codeVerifier": bad_verifier,
                "redirectUri": "https://secops.test/cb",
            },
        )
        assert bad_token_resp.status_code == 400
        assert "PKCE code_verifier does not match" in bad_token_resp.text


@pytest.mark.asyncio
async def test_oauth_code_replay_rejected():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        org_id = "test-org-alpha"
        token = generate_dev_jwt("alice", "alice@test.com", org_id)
        headers = {"Authorization": f"Bearer {token}", "X-Organization-Id": org_id}

        reg_resp = await client.post(
            "/api/v1/apps",
            headers=headers,
            json={"name": "Replay Test App", "allowedCallbackUrls": ["https://replay.test/cb"]},
        )
        client_id = reg_resp.json()["clientId"]
        client_secret = reg_resp.json()["clientSecret"]

        verifier, challenge = generate_pkce_pair()
        authz_resp = await client.get(
            "/api/v1/oauth/authorize",
            headers=headers,
            params={
                "client_id": client_id,
                "redirect_uri": "https://replay.test/cb",
                "code_challenge": challenge,
                "response_type": "code",
                "format": "json",
            },
        )
        code = authz_resp.json()["code"]

        # First exchange: Success
        resp1 = await client.post(
            "/api/v1/oauth/token",
            json={
                "grantType": "authorization_code",
                "clientId": client_id,
                "clientSecret": client_secret,
                "code": code,
                "codeVerifier": verifier,
                "redirectUri": "https://replay.test/cb",
            },
        )
        assert resp1.status_code == 200

        # Second exchange with the same code: Replay attack prevention
        resp2 = await client.post(
            "/api/v1/oauth/token",
            json={
                "grantType": "authorization_code",
                "clientId": client_id,
                "clientSecret": client_secret,
                "code": code,
                "codeVerifier": verifier,
                "redirectUri": "https://replay.test/cb",
            },
        )
        assert resp2.status_code == 400
        assert "consumed" in resp2.text.lower()
