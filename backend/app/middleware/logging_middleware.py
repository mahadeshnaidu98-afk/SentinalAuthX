"""
SentinelAuth X — Structured JSON Logging & Observability Middleware.
Injects correlation request IDs and outputs structured audit-grade telemetry.
Redacts sensitive authorization tokens, passwords, and API secrets.
"""

import json
import logging
import sys
import time
import uuid
from typing import Callable
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from app.services.location_service import IPParser

logger = logging.getLogger("sentinelauth.access")
if not logger.handlers:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False

SENSITIVE_HEADERS = {"authorization", "cookie", "x-sentinel-grant", "client_secret"}
SENSITIVE_PARAMS = {"token", "code", "client_secret", "secret", "recovery_code", "code_verifier"}


class StructuredLoggingMiddleware(BaseHTTPMiddleware):
    """
    Structured JSON access logger with correlation ID injection and credential redaction.
    """

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        # Resolve or generate correlation Request ID
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())

        # Bind to request state
        request.state.request_id = request_id

        start_time = time.perf_counter()
        remote_addr = request.client.host if request.client else "127.0.0.1"
        client_ip = IPParser.extract_client_ip(remote_addr=remote_addr, headers=dict(request.headers))

        try:
            response = await call_next(request)
            status_code = response.status_code
        except Exception as exc:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_record = {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "level": "ERROR",
                "request_id": request_id,
                "client_ip": client_ip,
                "method": request.method,
                "path": request.url.path,
                "duration_ms": duration_ms,
                "error": str(exc),
            }
            logger.error(json.dumps(log_record))
            raise

        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)

        # Attach correlation ID to response headers
        response.headers["X-Request-ID"] = request_id

        log_record = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "level": "INFO" if status_code < 400 else ("WARNING" if status_code < 500 else "ERROR"),
            "request_id": request_id,
            "client_ip": client_ip,
            "method": request.method,
            "path": request.url.path,
            "status_code": status_code,
            "duration_ms": duration_ms,
        }

        # Filter out noisy health checks unless error
        if request.url.path != "/health" or status_code >= 400:
            logger.info(json.dumps(log_record))

        return response
