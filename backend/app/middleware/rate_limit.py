"""
SentinelAuth X — Distributed Sliding Window Rate Limiting Middleware.
Supports Redis-backed atomic Lua-script sliding window rate limiting for multi-worker
deployments, with safe fail-closed outage handling and trusted-proxy IP extraction.
"""

import logging
import os
import threading
import time
import uuid
from collections import deque
from typing import Any, Callable, Dict, Optional, Tuple

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.services.location_service import IPParser

logger = logging.getLogger("sentinelauth.ratelimit")

# Atomic Lua script for Redis sorted-set sliding window throttling.
# Avoids race conditions across concurrent workers and enforces TTL cleanup.
SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local cutoff = now_ms - window_ms

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)
if count >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_ms = window_ms
    if #oldest >= 2 then
        retry_ms = math.max(1000, tonumber(oldest[2]) + window_ms - now_ms)
    end
    redis.call('PEXPIRE', key, window_ms)
    return {0, math.ceil(retry_ms / 1000), count}
end

redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms)
return {1, 0, count + 1}
"""


class RateLimitBackendUnavailableError(Exception):
    """Raised when the configured shared Redis rate-limit store cannot be reached."""
    pass


class InMemoryRateLimitStore:
    """Thread-safe local sliding-window store for single-process dev/test usage."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._windows: Dict[str, deque] = {}

    def is_allowed(self, key: str, max_requests: int, window_seconds: int) -> Tuple[bool, int]:
        now = time.time()
        cutoff = now - window_seconds

        with self._lock:
            if key not in self._windows:
                self._windows[key] = deque()

            window = self._windows[key]
            while window and window[0] <= cutoff:
                window.popleft()

            if len(window) >= max_requests:
                oldest = window[0]
                retry_after = max(1, int(oldest + window_seconds - now))
                return False, retry_after

            window.append(now)
            return True, 0

    def reset(self, key: Optional[str] = None) -> None:
        with self._lock:
            if key:
                self._windows.pop(key, None)
            else:
                self._windows.clear()


class RedisRateLimitStore:
    """
    Distributed Redis-backed sliding-window store using an atomic Lua script.
    Prevents race conditions across horizontal workers and cleans up expired keys via PEXPIRE.
    """

    KEY_PREFIX = "sentinel:rl:"

    def __init__(self, redis_url: Optional[str] = None, redis_client: Optional[Any] = None) -> None:
        self._redis_url = redis_url
        self._client = redis_client
        self._script = None
        self._lock = threading.Lock()

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        if not self._redis_url:
            raise RateLimitBackendUnavailableError("REDIS_URL is not configured.")
        try:
            import redis
        except ImportError as exc:
            raise RateLimitBackendUnavailableError("Python 'redis' package is not installed.") from exc

        with self._lock:
            if self._client is None:
                self._client = redis.Redis.from_url(
                    self._redis_url,
                    decode_responses=True,
                    socket_connect_timeout=1.5,
                    socket_timeout=1.5,
                )
        return self._client

    def _get_script(self, client: Any) -> Any:
        if self._script is None:
            self._script = client.register_script(SLIDING_WINDOW_LUA)
        return self._script

    def is_allowed(self, key: str, max_requests: int, window_seconds: int) -> Tuple[bool, int]:
        try:
            client = self._get_client()
            now_ms = int(time.time() * 1000)
            window_ms = int(window_seconds * 1000)
            member = f"{now_ms}:{uuid.uuid4().hex}"
            full_key = f"{self.KEY_PREFIX}{key}"

            if hasattr(client, "register_script"):
                script = self._get_script(client)
                result = script(keys=[full_key], args=[now_ms, window_ms, max_requests, member])
            else:
                # Fallback for lightweight mock/embedded Redis clients implementing eval()
                result = client.eval(SLIDING_WINDOW_LUA, 1, full_key, now_ms, window_ms, max_requests, member)

            allowed = int(result[0]) == 1
            retry_after = int(result[1])
            return allowed, retry_after
        except RateLimitBackendUnavailableError:
            raise
        except Exception as exc:
            raise RateLimitBackendUnavailableError(f"Redis rate limit operation failed: {type(exc).__name__}") from exc

    def reset(self, key: Optional[str] = None) -> None:
        try:
            client = self._get_client()
            if key:
                client.delete(f"{self.KEY_PREFIX}{key}")
            else:
                keys = list(client.scan_iter(match=f"{self.KEY_PREFIX}*")) if hasattr(client, "scan_iter") else []
                if keys:
                    client.delete(*keys)
        except Exception as exc:
            logger.warning(f"Failed to reset Redis rate limit state: {type(exc).__name__}")

    def ping(self) -> bool:
        try:
            client = self._get_client()
            return bool(client.ping())
        except Exception:
            return False


class SlidingWindowRateLimiter:
    """
    Unified sliding window rate limiter supporting distributed Redis storage
    with explicit local fallback only for dev/test, and safe fail-closed outage handling.
    """

    def __init__(self, redis_url: Optional[str] = None, redis_client: Optional[Any] = None) -> None:
        self._memory_store = InMemoryRateLimitStore()
        self._redis_store: Optional[RedisRateLimitStore] = None
        if redis_client is not None:
            self._redis_store = RedisRateLimitStore(redis_client=redis_client)
        elif redis_url:
            self._redis_store = RedisRateLimitStore(redis_url=redis_url)
        else:
            env_redis = os.getenv("REDIS_URL", "").strip()
            backend_pref = os.getenv("RATE_LIMIT_BACKEND", "auto").strip().lower()
            if backend_pref != "memory" and env_redis:
                self._redis_store = RedisRateLimitStore(redis_url=env_redis)

    def configure_redis(self, redis_url: Optional[str] = None, redis_client: Optional[Any] = None) -> None:
        """Configures or replaces the active Redis store (e.g. from env or test fixture)."""
        if redis_client is not None:
            self._redis_store = RedisRateLimitStore(redis_client=redis_client)
        elif redis_url and redis_url.strip():
            self._redis_store = RedisRateLimitStore(redis_url=redis_url.strip())
        else:
            self._redis_store = None

    @property
    def is_distributed(self) -> bool:
        return self._redis_store is not None

    @staticmethod
    def get_fail_mode() -> str:
        """
        Determines failure behavior when Redis becomes unavailable:
        - 'closed' (default): Fail closed with HTTP 503 on rate-limited auth endpoints.
        - 'degraded_local': Apply a strict conservative per-worker cap (1/5th of limit, min 1).
        """
        return os.getenv("RATE_LIMIT_FAIL_MODE", "closed").strip().lower()

    def is_allowed(self, key: str, max_requests: int, window_seconds: int) -> Tuple[bool, int]:
        """
        Determines whether the request for key is allowed under the sliding window.
        Returns: (is_allowed, retry_after_seconds)
        Raises RateLimitBackendUnavailableError when Redis is unavailable in fail-closed mode.
        """
        # Dynamically check REDIS_URL if environment was updated after module import
        if self._redis_store is None and os.getenv("RATE_LIMIT_BACKEND", "auto").strip().lower() != "memory":
            env_redis = os.getenv("REDIS_URL", "").strip()
            if env_redis and os.getenv("APP_ENV", "development").strip().lower() != "test":
                self._redis_store = RedisRateLimitStore(redis_url=env_redis)

        if self._redis_store is not None:
            try:
                return self._redis_store.is_allowed(key, max_requests, window_seconds)
            except RateLimitBackendUnavailableError:
                fail_mode = self.get_fail_mode()
                logger.error(f"Redis rate-limit store unavailable; fail_mode={fail_mode}")
                if fail_mode == "degraded_local":
                    strict_cap = max(1, max_requests // 5)
                    return self._memory_store.is_allowed(key, strict_cap, window_seconds)
                raise

        return self._memory_store.is_allowed(key, max_requests, window_seconds)

    def reset(self, key: Optional[str] = None) -> None:
        self._memory_store.reset(key)
        if self._redis_store is not None:
            self._redis_store.reset(key)

    def status(self) -> Dict[str, Any]:
        if self._redis_store is not None:
            healthy = self._redis_store.ping()
            return {
                "backend": "redis",
                "distributed": True,
                "failMode": self.get_fail_mode(),
                "status": "connected" if healthy else "unavailable",
            }
        return {
            "backend": "memory",
            "distributed": False,
            "failMode": self.get_fail_mode(),
            "status": "local_only",
        }


def validate_rate_limiter_configuration() -> None:
    """
    Validates rate limiter configuration for production deployments.
    Requires REDIS_URL in production unless rate limiting is explicitly disabled.
    """
    env = os.getenv("APP_ENV", os.getenv("ENVIRONMENT", "development")).strip().lower()
    if env in ("development", "dev", "test", "testing", "local"):
        return
    if os.getenv("DISABLE_RATE_LIMIT", "false").lower() in ("true", "1", "yes"):
        return
    if not os.getenv("REDIS_URL", "").strip():
        raise RuntimeError(
            "CRITICAL SECURITY CONFIGURATION ERROR: REDIS_URL must be configured for distributed rate limiting "
            "in production. Single-instance in-memory rate limiting is not permitted in production."
        )


# Global limiter instance
limiter = SlidingWindowRateLimiter()

# Route-specific rate limits: path_prefix -> (max_requests, window_seconds)
ROUTE_LIMITS: Dict[str, Tuple[int, int]] = {
    "/api/v1/auth/gate": (10, 60),
    "/api/v1/auth/challenge/verify": (5, 60),
    "/api/v1/oauth/token": (20, 60),
    "/api/v1/telemetry/failed-login": (30, 60),
    "/api/v1/risk/geoip/": (30, 60),
    "/api/v1/risk/map/": (60, 60),
}


class RateLimitMiddleware(BaseHTTPMiddleware):
    """
    FastAPI / Starlette middleware enforcing sliding-window rate limits on sensitive endpoints.
    Uses trusted reverse-proxy traversal (`IPParser.extract_client_ip`) to prevent header spoofing.
    """

    def __init__(
        self,
        app,
        custom_limits: Optional[Dict[str, Tuple[int, int]]] = None,
        rate_limiter: Optional[SlidingWindowRateLimiter] = None,
    ):
        super().__init__(app)
        self.limits = custom_limits or ROUTE_LIMITS
        self._limiter = rate_limiter or limiter

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        if os.getenv("DISABLE_RATE_LIMIT", "false").lower() in ("true", "1", "yes"):
            return await call_next(request)

        path = request.url.path

        limit_config = None
        for route_prefix, config in self.limits.items():
            if path.startswith(route_prefix):
                limit_config = config
                break

        if not limit_config:
            return await call_next(request)

        max_req, window_sec = limit_config

        # Authoritative trusted-proxy client IP extraction (never blindly trust X-Forwarded-For)
        remote_addr = request.client.host if request.client else "127.0.0.1"
        client_ip = IPParser.extract_client_ip(remote_addr=remote_addr, headers=dict(request.headers))
        rate_key = f"{client_ip}:{path}"

        try:
            allowed, retry_after = self._limiter.is_allowed(
                rate_key,
                max_requests=max_req,
                window_seconds=window_sec,
            )
        except RateLimitBackendUnavailableError:
            return JSONResponse(
                status_code=503,
                content={
                    "error": "rate_limit_backend_unavailable",
                    "message": "Authentication throttling backend is temporarily unavailable. Request safely rejected.",
                },
                headers={"Retry-After": "5"},
            )

        if not allowed:
            headers = {
                "Retry-After": str(retry_after),
                "X-RateLimit-Limit": str(max_req),
                "X-RateLimit-Window": f"{window_sec}s",
            }
            return JSONResponse(
                status_code=429,
                content={
                    "error": "rate_limit_exceeded",
                    "message": f"Rate limit exceeded. Try again in {retry_after} second(s).",
                    "retryAfter": retry_after,
                },
                headers=headers,
            )

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(max_req)
        return response
