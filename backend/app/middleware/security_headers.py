"""
SentinelAuth X — Security Headers Middleware.
Applies OWASP-recommended HTTP security headers to all responses.
"""

from typing import Callable
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Applies production-grade defense-in-depth HTTP security headers to protect against
    clickjacking, MIME-sniffing, XSS, and man-in-the-middle attacks.
    """

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)

        # 1. HTTP Strict Transport Security (HSTS)
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"

        # 2. Prevent MIME-sniffing
        response.headers["X-Content-Type-Options"] = "nosniff"

        # 3. Clickjacking protection
        response.headers["X-Frame-Options"] = "DENY"

        # 4. Content Security Policy (strict defaults)
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none';"

        # 5. Referrer Policy
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        # 6. Legacy XSS filter activation
        response.headers["X-XSS-Protection"] = "1; mode=block"

        return response
