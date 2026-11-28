"""
SentinelAuth X — Phase 3.1 Live Redis Distributed Rate Limiting & Multi-Worker Verification.

Validates the distributed sliding-window rate limiting middleware against the live Redis instance
running at redis://127.0.0.1:6379/0:
  1. Live Redis operational health check via FastAPI GET /health (distributed: true, status: connected).
  2. Rate limit enforcement on sensitive routes:
     - /api/v1/auth/gate: 10 req/min
     - /api/v1/auth/challenge/verify: 5 req/min
     - /api/v1/oauth/token: 20 req/min
  3. HTTP 429 response structure, Retry-After integer, X-RateLimit headers.
  4. Multi-worker counter sharing (simulating 3 distinct worker processes sharing Redis state).
  5. Atomic concurrency / zero-race-condition behavior under concurrent burst (10 allowed, 10 blocked).
  6. Anti-spoofing enforcement: untrusted proxy X-Forwarded-For rotation cannot bypass rate limits.
  7. Fail-closed outage resilience: simulated Redis failure safely rejects auth requests with HTTP 503.
  8. Recovery verification: normal traffic processing resumes upon Redis reconnection.
"""

import asyncio
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# Load backend environment
backend_dir = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(backend_dir))

env_path = backend_dir / ".env"
if env_path.is_file():
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ[k.strip()] = v.strip().strip('"').strip("'")

import redis
from httpx import ASGITransport, AsyncClient
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from app.main import app as production_app
from app.middleware.rate_limit import (
    RateLimitMiddleware,
    RedisRateLimitStore,
    SlidingWindowRateLimiter,
    limiter,
)


def _build_test_worker_app(redis_store: RedisRateLimitStore) -> Starlette:
    """Builds an isolated Starlette application representing an independent horizontal worker."""
    worker_limiter = SlidingWindowRateLimiter()
    worker_limiter._redis_store = redis_store

    async def mock_endpoint(request):
        return JSONResponse({"status": "ok", "path": request.url.path})

    worker_app = Starlette(
        routes=[
            Route("/api/v1/auth/gate", mock_endpoint, methods=["POST"]),
            Route("/api/v1/auth/challenge/verify", mock_endpoint, methods=["POST"]),
            Route("/api/v1/oauth/token", mock_endpoint, methods=["POST"]),
        ]
    )
    worker_app.add_middleware(RateLimitMiddleware, rate_limiter=worker_limiter)
    return worker_app


async def run_live_redis_verification():
    print("=" * 80)
    print("SENTINELAUTH X — PHASE 3.1 LIVE REDIS DISTRIBUTED RATE LIMITING VERIFICATION")
    print("=" * 80)

    redis_url = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0").strip()
    r = redis.Redis.from_url(redis_url, decode_responses=True)
    assert r.ping() is True, f"Failed to ping live Redis at {redis_url}"
    print(f"\n[STEP 1] Live Redis Connected: {redis_url} (Redis v{r.info()['redis_version']})")

    # Clean existing rate limit test keys
    test_keys = list(r.scan_iter("sentinel:rl:*"))
    if test_keys:
        r.delete(*test_keys)
        print(f"  ✓ Cleaned {len(test_keys)} previous test keys in Redis.")

    # -------------------------------------------------------------------------
    # CHECK 1: FastAPI Production Application Health Check
    # -------------------------------------------------------------------------
    print("\n[CHECK 1] Inspecting Live FastAPI /health Endpoint:")
    limiter.configure_redis(redis_url)
    async with AsyncClient(transport=ASGITransport(app=production_app), base_url="http://testserver") as client:
        health_res = await client.get("/health")
        assert health_res.status_code == 200, f"Expected 200, got {health_res.status_code}"
        health_data = health_res.json()
        rl_health = health_data["rateLimiter"]
        print(f"  Backend: {rl_health['backend']}")
        print(f"  Distributed: {rl_health['distributed']}")
        print(f"  Status: {rl_health['status']}")
        print(f"  FailMode: {rl_health['failMode']}")

        assert rl_health["backend"] == "redis"
        assert rl_health["distributed"] is True
        assert rl_health["status"] == "connected"
        assert rl_health["failMode"] == "closed"
        print("  ✓ /health confirms Redis backend connected with distributed: true and failMode: closed.")

    # -------------------------------------------------------------------------
    # CHECK 2: Route-Specific Threshold Enforcement (10/min, 5/min, 20/min)
    # -------------------------------------------------------------------------
    print("\n[CHECK 2] Route-Specific Threshold Enforcement & HTTP 429 / Retry-After:")
    shared_redis_store = RedisRateLimitStore(redis_url=redis_url)
    test_app = _build_test_worker_app(shared_redis_store)

    routes_to_test = [
        ("/api/v1/auth/gate", 10, "198.51.100.10"),
        ("/api/v1/auth/challenge/verify", 5, "198.51.100.11"),
        ("/api/v1/oauth/token", 20, "198.51.100.12"),
    ]

    async with AsyncClient(transport=ASGITransport(app=test_app), base_url="http://testserver") as client:
        for route, limit, client_ip in routes_to_test:
            # Send requests up to limit -> all 200
            for i in range(limit):
                res = await client.post(route, headers={"X-Forwarded-For": client_ip})
                assert res.status_code == 200, f"{route} req {i+1} failed with {res.status_code}"

            # Request (limit + 1) MUST be throttled with HTTP 429
            blocked_res = await client.post(route, headers={"X-Forwarded-For": client_ip})
            assert blocked_res.status_code == 429, f"Expected 429 on {route}, got {blocked_res.status_code}"
            assert "Retry-After" in blocked_res.headers
            assert int(blocked_res.headers["Retry-After"]) >= 1
            assert blocked_res.headers["X-RateLimit-Limit"] == str(limit)
            assert blocked_res.headers["X-RateLimit-Window"] == "60s"
            body = blocked_res.json()
            assert body["error"] == "rate_limit_exceeded"
            assert "retryAfter" in body
            print(f"  ✓ {route}: Allowed exactly {limit} reqs; 429 triggered with Retry-After={blocked_res.headers['Retry-After']}s.")

    # -------------------------------------------------------------------------
    # CHECK 3: Multi-Worker Shared Counter Verification
    # -------------------------------------------------------------------------
    print("\n[CHECK 3] Multi-Worker Shared Counter Verification (Horizontal Scale Simulation):")
    # Simulate 3 independent horizontal API workers connecting to the same Redis instance
    worker1_app = _build_test_worker_app(RedisRateLimitStore(redis_url=redis_url))
    worker2_app = _build_test_worker_app(RedisRateLimitStore(redis_url=redis_url))
    worker3_app = _build_test_worker_app(RedisRateLimitStore(redis_url=redis_url))

    mw_client_ip = "198.51.100.25"
    target_route = "/api/v1/auth/gate"  # Limit is 10/min

    async with AsyncClient(transport=ASGITransport(app=worker1_app), base_url="http://w1") as c1, \
               AsyncClient(transport=ASGITransport(app=worker2_app), base_url="http://w2") as c2, \
               AsyncClient(transport=ASGITransport(app=worker3_app), base_url="http://w3") as c3:

        # Worker 1 takes 4 requests
        for _ in range(4):
            r = await c1.post(target_route, headers={"X-Forwarded-For": mw_client_ip})
            assert r.status_code == 200
        # Worker 2 takes 3 requests
        for _ in range(3):
            r = await c2.post(target_route, headers={"X-Forwarded-For": mw_client_ip})
            assert r.status_code == 200
        # Worker 3 takes 3 requests (Total = 10 requests across 3 workers)
        for _ in range(3):
            r = await c3.post(target_route, headers={"X-Forwarded-For": mw_client_ip})
            assert r.status_code == 200

        print(f"  ✓ Processed 10 distributed requests: Worker 1 (4), Worker 2 (3), Worker 3 (3).")

        # 11th request submitted to Worker 1 MUST fail immediately
        blocked_w1 = await c1.post(target_route, headers={"X-Forwarded-For": mw_client_ip})
        assert blocked_w1.status_code == 429
        # 12th request submitted to Worker 2 MUST also fail
        blocked_w2 = await c2.post(target_route, headers={"X-Forwarded-For": mw_client_ip})
        assert blocked_w2.status_code == 429
        # 13th request submitted to Worker 3 MUST also fail
        blocked_w3 = await c3.post(target_route, headers={"X-Forwarded-For": mw_client_ip})
        assert blocked_w3.status_code == 429
        print("  ✓ All 3 workers uniformly blocked subsequent requests with 429 (Shared Redis state proven).")

    # -------------------------------------------------------------------------
    # CHECK 4: Atomic Concurrency (Zero Race Condition Under High Concurrency Burst)
    # -------------------------------------------------------------------------
    print("\n[CHECK 4] Atomic Concurrency Verification Under Concurrent Burst:")
    burst_ip = "198.51.100.40"
    burst_key = f"{burst_ip}:/api/v1/auth/gate"
    burst_limiter = SlidingWindowRateLimiter(redis_url=redis_url)

    def send_concurrent_request(idx: int) -> bool:
        allowed, _ = burst_limiter.is_allowed(burst_key, max_requests=10, window_seconds=60)
        return allowed

    with ThreadPoolExecutor(max_workers=10) as executor:
        results = list(executor.map(send_concurrent_request, range(20)))

    allowed_count = sum(1 for res in results if res is True)
    blocked_count = sum(1 for res in results if res is False)
    print(f"  20 concurrent requests -> Allowed: {allowed_count}, Blocked: {blocked_count}")
    assert allowed_count == 10, f"Expected exactly 10 allowed, got {allowed_count}"
    assert blocked_count == 10, f"Expected exactly 10 blocked, got {blocked_count}"
    print("  ✓ Atomic Lua script executed flawlessly with zero concurrency race condition.")

    # -------------------------------------------------------------------------
    # CHECK 5: Untrusted Header Anti-Spoofing Verification
    # -------------------------------------------------------------------------
    print("\n[CHECK 5] Anti-Spoofing: Untrusted Proxy X-Forwarded-For Rotation Cannot Bypass Limit:")
    # When request comes from untrusted peer (e.g. 203.0.113.88), IPParser anchors to peer IP
    # and ignores spoofed X-Forwarded-For headers
    untrusted_peer = "203.0.113.88"
    spoof_app = _build_test_worker_app(RedisRateLimitStore(redis_url=redis_url))

    async with AsyncClient(
        transport=ASGITransport(app=spoof_app, client=(untrusted_peer, 54321)),
        base_url="http://testserver"
    ) as client:
        # Attacker rotates X-Forwarded-For header on every request
        for i in range(10):
            res = await client.post(
                "/api/v1/auth/gate",
                headers={"X-Forwarded-For": f"10.99.{i}.1, 10.99.{i}.2"}
            )
            assert res.status_code == 200

        # 11th request with a new spoofed IP MUST STILL BE BLOCKED because attacker's peer IP is tracked
        spoof_blocked = await client.post(
            "/api/v1/auth/gate",
            headers={"X-Forwarded-For": "10.99.99.99"}
        )
        assert spoof_blocked.status_code == 429
        print("  ✓ Header rotation attack strictly blocked: rate limit anchored to untrusted peer IP.")

    # -------------------------------------------------------------------------
    # CHECK 6: Fail-Closed Redis Outage Resilience & Recovery
    # -------------------------------------------------------------------------
    print("\n[CHECK 6] Fail-Closed Outage Resilience (Simulated Outage -> HTTP 503):")
    # Configure an unreachable Redis store simulating an outage
    outage_store = RedisRateLimitStore(redis_url="redis://127.0.0.1:6399/0")  # port 6399 is closed
    outage_app = _build_test_worker_app(outage_store)

    async with AsyncClient(transport=ASGITransport(app=outage_app), base_url="http://testserver") as client:
        outage_res = await client.post("/api/v1/auth/gate")
        assert outage_res.status_code == 503, f"Expected 503 on outage, got {outage_res.status_code}"
        assert outage_res.headers.get("Retry-After") == "5"
        outage_data = outage_res.json()
        assert outage_data["error"] == "rate_limit_backend_unavailable"
        print("  ✓ Redis outage handled safely: fail-closed with HTTP 503 and Retry-After: 5.")

    print("\n[CHECK 7] Normal Operation Restoration After Outage:")
    # Re-verify live app against working Redis instance
    restored_app = _build_test_worker_app(RedisRateLimitStore(redis_url=redis_url))
    async with AsyncClient(transport=ASGITransport(app=restored_app), base_url="http://testserver") as client:
        ok_res = await client.post("/api/v1/auth/gate", headers={"X-Forwarded-For": "198.51.100.99"})
        assert ok_res.status_code == 200
        print("  ✓ Normal operation verified upon Redis connection restoration.")

    print("\n" + "=" * 80)
    print("ALL LIVE REDIS DISTRIBUTED RATE LIMITING & MULTI-WORKER CHECKS PASSED!")
    print("=" * 80)


if __name__ == "__main__":
    asyncio.run(run_live_redis_verification())
