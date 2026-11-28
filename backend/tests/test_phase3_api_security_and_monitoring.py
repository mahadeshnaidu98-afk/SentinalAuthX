"""
SentinelAuth X — Phase 3 Test Suite: API Security, Alert Triage, Observability & Rate Limiting.
"""

import time
import pytest
from httpx import AsyncClient, ASGITransport
from app.main import app
from app.auth import DEFAULT_DEV_JWT_SECRET
from app.middleware.rate_limit import limiter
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


@pytest.mark.asyncio
async def test_security_headers_and_correlation_id():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Custom X-Request-ID
        resp = await client.get("/health", headers={"X-Request-ID": "req-custom-9999"})
        assert resp.status_code == 200
        headers = resp.headers

        # Verify Correlation ID echoed
        assert headers.get("X-Request-ID") == "req-custom-9999"

        # Verify Defense-in-depth Security Headers
        assert "max-age=31536000" in headers.get("Strict-Transport-Security", "")
        assert headers.get("X-Content-Type-Options") == "nosniff"
        assert headers.get("X-Frame-Options") == "DENY"
        assert "default-src 'self'" in headers.get("Content-Security-Policy", "")
        assert headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"


@pytest.mark.asyncio
async def test_alert_triage_workflow():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        org_id = "test-org-alpha"
        token = generate_dev_jwt("alice", "alice@test.com", org_id)
        headers = {"Authorization": f"Bearer {token}", "X-Organization-Id": org_id}

        # 1. Assign alert
        assign_resp = await client.post(
            "/api/v1/alerts/alert-test-101/assign",
            headers=headers,
            json={"assignedTo": "analyst-charlie", "notes": "Investigating impossible travel anomaly."},
        )
        assert assign_resp.status_code == 200, assign_resp.text
        data = assign_resp.json()
        assert data["status"] == "investigating"
        assert data["assignedTo"] == "analyst-charlie"

        # 2. Dismiss alert
        dismiss_resp = await client.post(
            "/api/v1/alerts/alert-test-101/dismiss",
            headers=headers,
            json={"reason": "Verified corporate VPN IP address."},
        )
        assert dismiss_resp.status_code == 200
        dismiss_data = dismiss_resp.json()
        assert dismiss_data["status"] == "dismissed"
        assert dismiss_data["isResolved"] is True


@pytest.mark.asyncio
async def test_security_timeline_and_report_export():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        org_id = "test-org-alpha"
        token = generate_dev_jwt("alice", "alice@test.com", org_id)
        headers = {"Authorization": f"Bearer {token}", "X-Organization-Id": org_id}

        # 1. Fetch Timeline
        timeline_resp = await client.get("/api/v1/activity/timeline", headers=headers)
        assert timeline_resp.status_code == 200
        timeline_data = timeline_resp.json()
        assert "events" in timeline_data
        assert "totalCount" in timeline_data

        # 2. Export Report as JSON
        export_json = await client.get("/api/v1/reports/export?format=json", headers=headers)
        assert export_json.status_code == 200
        assert "application/json" in export_json.headers.get("content-type", "")
        assert "records" in export_json.json()

        # 3. Export Report as CSV
        export_csv = await client.get("/api/v1/reports/export?format=csv", headers=headers)
        assert export_csv.status_code == 200
        assert "text/csv" in export_csv.headers.get("content-type", "")
        assert "user_email,ip_address" in export_csv.text or "id," in export_csv.text


@pytest.mark.asyncio
async def test_sliding_window_rate_limiting():
    """Verifies that exceeding the sliding window threshold returns HTTP 429."""
    limiter.reset()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Route limit for /api/v1/auth/challenge/verify is 5 requests per 60s
        for i in range(5):
            res = await client.post(
                "/api/v1/auth/challenge/verify",
                json={"challengeId": "dummy", "code": "123456"},
            )
            # Should not be 429
            assert res.status_code in (401, 403, 404, 422)

        # 6th request triggers rate limit
        res_throttled = await client.post(
            "/api/v1/auth/challenge/verify",
            json={"challengeId": "dummy", "code": "123456"},
        )
        assert res_throttled.status_code == 429
        assert "Retry-After" in res_throttled.headers
        assert res_throttled.json()["error"] == "rate_limit_exceeded"

    # Reset limiter after test
    limiter.reset()
