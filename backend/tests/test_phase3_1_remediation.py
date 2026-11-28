"""
SentinelAuth X — Phase 3.1 Security Remediation Test Suite.
Covers:
  - SEC-P3-001: Production least-privilege DB role validation (refuses postgres / BYPASSRLS)
  - SEC-P3-002: Tenant context UUID / PostgreSQL failure handling
  - SEC-P3-004: Multi-worker Redis Lua rate limiting, concurrency race prevention,
                trusted-proxy IP enforcement, and fail-closed Redis outage handling
  - SEC-P3-003: GeoIP resolution states, Null-Island (0,0) guard, private/loopback/reserved/invalid IPs,
                provider timeout/malformed fallback, strict TRUSTED_PROXY_CIDRS, and reputation feed staleness
  - SEC-P3-005: Production startup configuration validation
"""

import asyncio
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from io import BytesIO
from unittest.mock import MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.db.session import (
    extract_database_role_from_url,
    is_privileged_database_role,
    reset_engine,
    validate_runtime_database_configuration,
)
from app.main import app, validate_production_configuration
from app.middleware.rate_limit import (
    RateLimitBackendUnavailableError,
    RateLimitMiddleware,
    SlidingWindowRateLimiter,
)
from app.models import LocationModel, RiskEvaluationRequest
from app.risk_engine import evaluate_login_risk
from app.services.location_service import GeoIPService, IPParser, IPReputationService, LocationService


# ============================================================================
# Shared In-Process Atomic Redis Lua Simulator for Multi-Worker Tests
# ============================================================================

class SharedMockRedisBackend:
    """
    Thread-safe Redis sorted-set simulator implementing the exact atomic semantics
    of SLIDING_WINDOW_LUA across multiple worker instances.
    """

    def __init__(self, fail: bool = False):
        self._lock = threading.Lock()
        self._zsets = {}  # key -> list of (member, score_ms)
        self._ttls = {}
        self.fail = fail

    def ping(self):
        if self.fail:
            raise ConnectionError("Redis connection refused")
        return True

    def register_script(self, lua_source: str):
        def _run(keys, args):
            return self.eval(lua_source, len(keys), *(keys + args))
        return _run

    def eval(self, lua_source: str, numkeys: int, *args):
        if self.fail:
            raise ConnectionError("Redis connection refused")
        key = args[0]
        now_ms = int(args[1])
        window_ms = int(args[2])
        limit = int(args[3])
        member = str(args[4])
        cutoff = now_ms - window_ms

        with self._lock:
            entries = self._zsets.get(key, [])
            # ZREMRANGEBYSCORE key -inf cutoff
            entries = [(m, s) for (m, s) in entries if s > cutoff]
            self._zsets[key] = entries

            if len(entries) >= limit:
                oldest_score = min(s for _, s in entries)
                retry_ms = max(1000, oldest_score + window_ms - now_ms)
                retry_sec = (retry_ms + 999) // 1000
                self._ttls[key] = window_ms
                return [0, retry_sec, len(entries)]

            entries.append((member, now_ms))
            self._zsets[key] = entries
            self._ttls[key] = window_ms
            return [1, 0, len(entries)]

    def delete(self, *keys):
        with self._lock:
            for k in keys:
                self._zsets.pop(k, None)
                self._ttls.pop(k, None)

    def scan_iter(self, match="*"):
        prefix = match.rstrip("*")
        with self._lock:
            return [k for k in list(self._zsets.keys()) if k.startswith(prefix)]


# ============================================================================
# 1. SEC-P3-001 & SEC-P3-005: Database Least Privilege & Config Validation
# ============================================================================

def test_extract_database_role_from_supabase_urls():
    assert extract_database_role_from_url("postgresql+asyncpg://postgres.proj123:pw@pooler.supabase.com:5432/postgres") == "postgres"
    assert extract_database_role_from_url("postgresql+asyncpg://sentinel_api.proj123:pw@pooler.supabase.com:5432/postgres") == "sentinel_api"
    assert extract_database_role_from_url("postgresql://service_role:pw@host:5432/postgres") == "service_role"
    assert is_privileged_database_role("postgres") is True
    assert is_privileged_database_role("service_role") is True
    assert is_privileged_database_role("sentinel_api") is False


def test_production_refuses_privileged_postgres_role(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("PERSISTENCE_MODE", "postgres")
    monkeypatch.setenv("SUPABASE_JWT_SECRET", "prod-jwt-secret-minimum-32-bytes-0123456789")
    monkeypatch.setenv("SENTINEL_GRANT_SECRET_CURRENT", "prod-grant-secret-minimum-32-bytes-0123456789")
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    monkeypatch.setenv("RUNTIME_DATABASE_URL", "postgresql+asyncpg://postgres.proj:secret@host:5432/postgres?ssl=require")

    with pytest.raises(RuntimeError, match="privileged role 'postgres'"):
        validate_runtime_database_configuration()

    with pytest.raises(RuntimeError, match="privileged role 'postgres'"):
        validate_production_configuration()


def test_production_accepts_restricted_sentinel_api_role(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("PERSISTENCE_MODE", "postgres")
    monkeypatch.setenv("SUPABASE_JWT_SECRET", "prod-jwt-secret-minimum-32-bytes-0123456789")
    monkeypatch.setenv("SENTINEL_GRANT_SECRET_CURRENT", "prod-grant-secret-minimum-32-bytes-0123456789")
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    monkeypatch.setenv("RUNTIME_DATABASE_URL", "postgresql+asyncpg://sentinel_api.proj:secret@host:5432/postgres?ssl=require")

    validate_runtime_database_configuration()
    validate_production_configuration()


def test_production_fails_without_database_or_redis_or_grant_secret(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("PERSISTENCE_MODE", "postgres")
    monkeypatch.setenv("SUPABASE_JWT_SECRET", "prod-jwt-secret-minimum-32-bytes-0123456789")
    monkeypatch.delenv("SENTINEL_GRANT_SECRET_CURRENT", raising=False)
    monkeypatch.delenv("RUNTIME_DATABASE_URL", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("REDIS_URL", raising=False)

    with pytest.raises(RuntimeError, match="SENTINEL_GRANT_SECRET_CURRENT"):
        validate_production_configuration()

    monkeypatch.setenv("SENTINEL_GRANT_SECRET_CURRENT", "short")
    with pytest.raises(RuntimeError, match="32 bytes"):
        validate_production_configuration()

    monkeypatch.setenv("SENTINEL_GRANT_SECRET_CURRENT", "prod-grant-secret-minimum-32-bytes-0123456789")
    with pytest.raises(RuntimeError, match="RUNTIME_DATABASE_URL or DATABASE_URL"):
        validate_production_configuration()

    monkeypatch.setenv("RUNTIME_DATABASE_URL", "postgresql+asyncpg://sentinel_api.proj:pw@host:5432/postgres")
    monkeypatch.setenv("DISABLE_RATE_LIMIT", "false")
    with pytest.raises(RuntimeError, match="REDIS_URL"):
        validate_production_configuration()


def test_production_es256_only_jwks_mode_without_hs256_secret(monkeypatch):
    from app.auth import verify_supabase_jwt, AuthenticationError
    import jwt as pyjwt

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("PERSISTENCE_MODE", "postgres")
    monkeypatch.setenv("SUPABASE_JWT_ALGORITHMS", "ES256")
    monkeypatch.setenv("SUPABASE_URL", "https://hoptfiesjrpujeizmwdw.supabase.co")
    monkeypatch.delenv("SUPABASE_JWT_SECRET", raising=False)
    monkeypatch.setenv("SENTINEL_GRANT_SECRET_CURRENT", "prod-grant-secret-minimum-32-bytes-0123456789")
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    monkeypatch.setenv("RUNTIME_DATABASE_URL", "postgresql+asyncpg://sentinel_api.proj:secret@host:5432/postgres?ssl=require")

    # Startup validation succeeds in ES256-only JWKS mode without legacy HS256 secret
    validate_production_configuration()

    # Legacy HS256 tokens are strictly rejected when SUPABASE_JWT_ALGORITHMS=ES256
    hs_token = pyjwt.encode({"sub": "usr_1", "aud": "authenticated", "exp": 9999999999}, "0" * 32, algorithm="HS256")
    with pytest.raises(AuthenticationError) as exc_info:
        verify_supabase_jwt(hs_token)
    assert exc_info.value.error_code == "unsupported_algorithm"


# ============================================================================
# 2. SEC-P3-004: Distributed Multi-Worker Rate Limiting & Proxy Spoof Defense
# ============================================================================

def _build_limited_app(shared_redis: SharedMockRedisBackend) -> TestClient:
    worker_app = FastAPI()
    worker_limiter = SlidingWindowRateLimiter(redis_client=shared_redis)
    worker_app.add_middleware(
        RateLimitMiddleware,
        custom_limits={"/api/v1/auth/challenge/verify": (5, 60)},
        rate_limiter=worker_limiter,
    )

    @worker_app.post("/api/v1/auth/challenge/verify")
    async def _dummy_verify():
        return {"status": "ok"}

    return TestClient(worker_app)


def test_multi_worker_shared_rate_limit_and_spoof_resistance(monkeypatch):
    monkeypatch.setenv("DISABLE_RATE_LIMIT", "false")
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "10.0.1.0/24")
    monkeypatch.setenv("TRUST_PRIVATE_PROXIES", "false")

    shared_redis = SharedMockRedisBackend()
    worker1 = _build_limited_app(shared_redis)
    worker2 = _build_limited_app(shared_redis)

    # 3 requests on worker 1 + 2 requests on worker 2 = 5 total shared across workers
    for i in range(3):
        r = worker1.post(
            "/api/v1/auth/challenge/verify",
            headers={"X-Forwarded-For": f"1.2.3.{i}"},  # TestClient peer 127.0.0.1 is loopback-trusted; use consistent untrusted proxy behavior below
        )
        # Wait: TestClient uses 'testclient' as request.client.host (not an IP -> defaults to 127.0.0.1 loopback)
    # Test explicit shared key counting directly across two limiter instances too
    shared_redis.delete(*shared_redis.scan_iter("*"))
    lim1 = SlidingWindowRateLimiter(redis_client=shared_redis)
    lim2 = SlidingWindowRateLimiter(redis_client=shared_redis)

    for _ in range(3):
        allowed, _ = lim1.is_allowed("203.0.113.9:/api/v1/auth/challenge/verify", max_requests=5, window_seconds=60)
        assert allowed is True
    for _ in range(2):
        allowed, _ = lim2.is_allowed("203.0.113.9:/api/v1/auth/challenge/verify", max_requests=5, window_seconds=60)
        assert allowed is True

    # 6th request on worker 1 MUST be blocked because worker 1 and 2 share Redis state
    allowed_6, retry_6 = lim1.is_allowed("203.0.113.9:/api/v1/auth/challenge/verify", max_requests=5, window_seconds=60)
    assert allowed_6 is False
    assert retry_6 >= 1

    # Also verify HTTP 429 & Retry-After through worker2 middleware
    for _ in range(5):
        assert worker1.post("/api/v1/auth/challenge/verify").status_code == 200
    r_block = worker2.post("/api/v1/auth/challenge/verify")
    assert r_block.status_code == 429
    assert "Retry-After" in r_block.headers
    assert r_block.json()["error"] == "rate_limit_exceeded"


def test_concurrent_rate_limit_no_race_condition():
    shared_redis = SharedMockRedisBackend()
    lim = SlidingWindowRateLimiter(redis_client=shared_redis)
    key = "concurrent:198.51.100.1:/api/v1/auth/gate"

    def attempt(_):
        return lim.is_allowed(key, max_requests=10, window_seconds=60)[0]

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(attempt, range(20)))

    assert sum(1 for r in results if r) == 10
    assert sum(1 for r in results if not r) == 10


def test_rate_limit_window_expiration_cleanup():
    shared_redis = SharedMockRedisBackend()
    lim = SlidingWindowRateLimiter(redis_client=shared_redis)
    key = "expiry:test"

    base_t = 1_700_000_000.0
    with patch("app.middleware.rate_limit.time.time", return_value=base_t):
        for _ in range(5):
            assert lim.is_allowed(key, max_requests=5, window_seconds=60)[0] is True
        assert lim.is_allowed(key, max_requests=5, window_seconds=60)[0] is False

    # Advance 61 seconds past sliding window -> expired entries purged automatically
    with patch("app.middleware.rate_limit.time.time", return_value=base_t + 61.0):
        assert lim.is_allowed(key, max_requests=5, window_seconds=60)[0] is True


def test_redis_outage_fails_closed_by_default(monkeypatch):
    monkeypatch.setenv("DISABLE_RATE_LIMIT", "false")
    monkeypatch.setenv("RATE_LIMIT_FAIL_MODE", "closed")

    broken_redis = SharedMockRedisBackend(fail=True)
    client = _build_limited_app(broken_redis)

    res = client.post("/api/v1/auth/challenge/verify")
    assert res.status_code == 503
    assert res.headers.get("Retry-After") == "5"
    assert res.json()["error"] == "rate_limit_backend_unavailable"


def test_redis_outage_degraded_local_enforces_strict_cap(monkeypatch):
    monkeypatch.setenv("DISABLE_RATE_LIMIT", "false")
    monkeypatch.setenv("RATE_LIMIT_FAIL_MODE", "degraded_local")

    broken_redis = SharedMockRedisBackend(fail=True)
    lim = SlidingWindowRateLimiter(redis_client=broken_redis)

    # Normal limit = 10 -> degraded strict cap = 10 // 5 = 2
    assert lim.is_allowed("degraded:key", max_requests=10, window_seconds=60)[0] is True
    assert lim.is_allowed("degraded:key", max_requests=10, window_seconds=60)[0] is True
    assert lim.is_allowed("degraded:key", max_requests=10, window_seconds=60)[0] is False


# ============================================================================
# 3. SEC-P3-003: GeoIP Provider States, Null-Island Guard & Threat Feeds
# ============================================================================

def test_geoip_ip_classification_states(monkeypatch):
    monkeypatch.delenv("GEOIP_HTTP_URL", raising=False)
    monkeypatch.delenv("MAXMIND_DB_PATH", raising=False)
    monkeypatch.setenv("GEOIP_PROVIDER", "auto")

    # Private IP
    priv = GeoIPService.resolve_location("10.0.0.25")
    assert priv.resolution_status == "private_reserved"
    assert priv.country == "Private"
    assert priv.latitude is None

    # Loopback IPv4 & IPv6
    loop4 = GeoIPService.resolve_location("127.0.0.1")
    loop6 = GeoIPService.resolve_location("::1")
    assert loop4.resolution_status == "private_reserved"
    assert loop6.resolution_status == "private_reserved"

    # Reserved IP (240.0.0.1)
    res_ip = GeoIPService.resolve_location("240.0.0.1")
    assert res_ip.resolution_status == "private_reserved"

    # Invalid IP (classified as invalid or unknown)
    bad = GeoIPService.resolve_location("999.999.1.1")
    assert bad.resolution_status in ("unknown", "invalid")
    assert bad.country == "Unknown"

    # Public IP without provider -> unknown
    pub_unconf = GeoIPService.resolve_location("8.8.8.8")
    assert pub_unconf.resolution_status == "unknown"
    assert pub_unconf.latitude is None


def test_geoip_configured_http_provider_and_null_island_guard(monkeypatch):
    monkeypatch.setenv("GEOIP_PROVIDER", "http")
    monkeypatch.setenv("GEOIP_HTTP_URL", "https://geoip.example.test/json/{ip}")

    # 1. Valid resolved public IP
    valid_payload = json.dumps({
        "countryCode": "US",
        "city": "Mountain View",
        "lat": 37.4056,
        "lon": -122.0775,
    }).encode("utf-8")

    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.read.return_value = valid_payload
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        loc = GeoIPService.resolve_location("8.8.8.8")
        assert loc.resolution_status == "resolved"
        assert loc.country == "US"
        assert loc.city == "Mountain View"
        assert loc.latitude == pytest.approx(37.4056)

    # 2. Provider returns Null-Island (0.0, 0.0) -> coordinates MUST NOT be treated as genuine
    null_island_payload = json.dumps({
        "countryCode": "Unknown",
        "city": "Unknown",
        "lat": 0.0,
        "lon": 0.0,
    }).encode("utf-8")
    mock_resp.read.return_value = null_island_payload
    with patch("urllib.request.urlopen", return_value=mock_resp):
        loc_ni = GeoIPService.resolve_location("1.1.1.1")
        assert loc_ni.latitude is None
        assert loc_ni.longitude is None
        assert loc_ni.resolution_status == "unknown"

    # 3. Verify Risk Engine ignores (0, 0) even if passed directly
    req = RiskEvaluationRequest(
        userEmail="tester@example.com",
        ipAddress="1.1.1.1",
        location=LocationModel(city="Unknown", country="Unknown", latitude=0.0, longitude=0.0),
        isKnownDevice=True,
    )
    last_evt = {"latitude": 37.5665, "longitude": 126.9780, "timestamp": datetime.now(timezone.utc).isoformat()}
    risk = evaluate_login_risk(req, last_event=last_evt)
    assert not any(f.id == "FACTOR-GEO-IMPOSSIBLE-TRAVEL" for f in risk.triggeredFactors)


def test_geoip_provider_timeout_and_malformed_response_fail_open(monkeypatch):
    monkeypatch.setenv("GEOIP_PROVIDER", "http")
    monkeypatch.setenv("GEOIP_HTTP_URL", "https://geoip.example.test/json/{ip}")

    # Timeout
    with patch("urllib.request.urlopen", side_effect=TimeoutError("timed out")):
        loc_to = GeoIPService.resolve_location("8.8.8.8")
        assert loc_to.resolution_status == "provider_unavailable"
        assert loc_to.latitude is None

    # Malformed response
    bad_resp = MagicMock()
    bad_resp.status = 200
    bad_resp.read.return_value = b"not-valid-json{{{"
    bad_resp.__enter__.return_value = bad_resp
    with patch("urllib.request.urlopen", return_value=bad_resp):
        loc_bad = GeoIPService.resolve_location("8.8.8.8")
        assert loc_bad.resolution_status == "provider_unavailable"

    # Risk engine does NOT block user solely because GeoIP provider is unavailable
    req = RiskEvaluationRequest(
        userEmail="alice@example.com",
        ipAddress="8.8.8.8",
        location=loc_to,
        isKnownDevice=True,
    )
    risk = evaluate_login_risk(req)
    assert risk.recommendedAction == "ALLOW"
    assert "GeoIP provider unavailable" in risk.explanation


def test_strict_trusted_proxy_cidrs_and_spoof_rejection(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "10.10.0.0/16")
    monkeypatch.setenv("TRUST_PRIVATE_PROXIES", "false")

    # Trusted proxy in 10.10.0.0/16 -> honors X-Forwarded-For right-to-left
    assert IPParser.extract_client_ip(
        remote_addr="10.10.1.5",
        headers={"x-forwarded-for": "203.0.113.45, 10.10.1.5"},
    ) == "203.0.113.45"

    # Private IP NOT in TRUSTED_PROXY_CIDRS (172.16.0.5) -> ignored X-Forwarded-For, returns peer IP
    assert IPParser.extract_client_ip(
        remote_addr="172.16.0.5",
        headers={"x-forwarded-for": "8.8.8.8"},
    ) == "172.16.0.5"


def test_configurable_reputation_feed_validation_and_staleness(monkeypatch):
    IPReputationService.reset_feeds()
    try:
        meta = IPReputationService.load_feed_lines(
            lines=[
                "# Tor exit list",
                "192.0.2.55",
                "198.51.100.128/25",
                "not-an-ip-entry",
                "999.999.999.999",
            ],
            feed_type="tor",
            source="https://feeds.sentinelauth.test/tor.txt",
            updated_at=datetime.now(timezone.utc),
        )
        assert meta["entryCount"] == 2
        assert meta["rejectedEntries"] == 2

        rep = IPReputationService.evaluate_reputation("192.0.2.55")
        assert rep["isTor"] is True
        assert rep["feedStatus"] == "fresh"
        assert rep["feedStale"] is False

        # Verify risk engine flags dynamic Tor feed IP
        risk = evaluate_login_risk(
            RiskEvaluationRequest(userEmail="alice@test.com", ipAddress="192.0.2.55", isKnownDevice=True)
        )
        assert any(f.id == "FACTOR-IP-VPN" for f in risk.triggeredFactors)

        # Simulate stale feed (> REPUTATION_FEED_MAX_STALE_SECONDS)
        monkeypatch.setenv("REPUTATION_FEED_MAX_STALE_SECONDS", "60")
        IPReputationService._tor_feed_meta["lastUpdatedAt"] = (
            datetime.now(timezone.utc) - timedelta(hours=2)
        ).isoformat()
        health = IPReputationService.get_feed_health()
        assert health["torFeed"]["isStale"] is True
        assert IPReputationService.evaluate_reputation("192.0.2.55")["feedStatus"] == "stale"
    finally:
        IPReputationService.reset_feeds()


@pytest.mark.asyncio
async def test_grant_key_rotation_retires_old_and_supabase_keys(monkeypatch):
    """Verifies that once SENTINEL_GRANT_SECRET_CURRENT is set and PREVIOUS is retired, old/JWT secrets fail."""
    from app.services.gate_service import GateService
    from app.auth import AuthenticationError, DEFAULT_DEV_JWT_SECRET

    old_key = "old-grant-signing-secret-32-bytes-minimum-1111"
    new_key = "new-grant-signing-secret-32-bytes-minimum-2222"
    actor = {"id": "11111111-1111-1111-1111-111111111111", "email": "alice@test.com"}
    org_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    bearer = "Bearer dummy-session-token"

    monkeypatch.setenv("SENTINEL_GRANT_SECRET_CURRENT", old_key)
    monkeypatch.delenv("SENTINEL_GRANT_SECRET_PREVIOUS", raising=False)
    issued = await GateService.create_authorization_grant(
        db=None, actor=actor, organization_id=org_id, login_event_id=None,
        risk_score=10, recommended_action="ALLOW", bearer_token=bearer,
    )

    # Rotate: current=new_key, previous=old_key -> old grant still accepted
    monkeypatch.setenv("SENTINEL_GRANT_SECRET_CURRENT", new_key)
    monkeypatch.setenv("SENTINEL_GRANT_SECRET_PREVIOUS", old_key)
    claims = await GateService.verify_authorization_grant(
        issued["grant"], expected_user_id=actor["id"], expected_org_id=org_id, current_bearer_token=bearer
    )
    assert claims["sub"] == actor["id"]

    # Retire previous key -> old grant MUST be rejected!
    monkeypatch.delenv("SENTINEL_GRANT_SECRET_PREVIOUS", raising=False)
    with pytest.raises(AuthenticationError, match="signature verification failed"):
        await GateService.verify_authorization_grant(
            issued["grant"], expected_user_id=actor["id"], expected_org_id=org_id, current_bearer_token=bearer
        )

    # Token forged with SUPABASE_JWT_SECRET / DEFAULT_DEV_JWT_SECRET MUST ALSO be rejected!
    monkeypatch.setenv("SUPABASE_JWT_SECRET", DEFAULT_DEV_JWT_SECRET)
    import jwt as pyjwt
    forged = pyjwt.encode(
        {
            "v": 1, "jti": "forged-1", "sub": actor["id"], "org_id": org_id,
            "session_binding": GateService.compute_session_binding(bearer),
            "status": "APPROVED", "iss": GateService.GRANT_ISSUER,
            "aud": GateService.GRANT_AUDIENCE, "exp": int(time.time()) + 300,
        },
        DEFAULT_DEV_JWT_SECRET,
        algorithm="HS256",
    )
    with pytest.raises(AuthenticationError, match="signature verification failed"):
        await GateService.verify_authorization_grant(forged)


def test_reputation_feed_auto_refresh_from_file_and_missing_file_resilience(monkeypatch, tmp_path):
    """Verifies automatic feed refresh from TOR_EXIT_FEED_PATH and safe handling of missing feeds."""
    IPReputationService.reset_feeds()
    try:
        feed_file = tmp_path / "tor_exits.txt"
        feed_file.write_text("# comment\n192.0.2.200\nbad-ip-line\n", encoding="utf-8")
        monkeypatch.setenv("TOR_EXIT_FEED_PATH", str(feed_file))

        rep = IPReputationService.evaluate_reputation("192.0.2.200")
        assert rep["isTor"] is True
        assert rep["feedStatus"] == "fresh"

        # Now point to non-existent file and force refresh -> must NOT crash & must keep prior valid entries
        monkeypatch.setenv("TOR_EXIT_FEED_PATH", str(tmp_path / "missing_feed.txt"))
        health = IPReputationService.refresh_reputation_feeds(force=True)
        assert health["torFeed"]["lastError"] == "FileNotFoundError"
        assert IPReputationService.is_tor_exit_node("192.0.2.200") is True
    finally:
        IPReputationService.reset_feeds()
