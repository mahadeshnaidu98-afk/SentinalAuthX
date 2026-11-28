# ==============================================================================
# SentinelAuth X — Production Multi-Stage Hardened Dockerfile
# ==============================================================================

# ------------------------------------------------------------------------------
# Stage 1: Dependency Builder
# ------------------------------------------------------------------------------
FROM python:3.13-slim AS builder

WORKDIR /build

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt /build/requirements.txt
RUN pip install --prefix=/install -r /build/requirements.txt

# ------------------------------------------------------------------------------
# Stage 2: Hardened Runtime Container
# ------------------------------------------------------------------------------
FROM python:3.13-slim AS runner

LABEL maintainer="SentinelAuth Security Engineering <security@sentinelauth.io>"
LABEL description="SentinelAuth X Zero-Trust Risk Engine & Gatekeeper API"

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/backend \
    APP_ENV=production \
    PERSISTENCE_MODE=postgres \
    PORT=8000

# Install runtime dependencies only
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Create unprivileged system user and group (Least-Privilege Principle)
RUN groupadd -g 10001 sentinel && \
    useradd -u 10001 -g sentinel -s /usr/sbin/nologin -d /app sentinel

# Copy installed Python packages from builder
COPY --from=builder /install /usr/local

# Copy application source code
COPY backend /app/backend
COPY examples /app/examples

# Set strict file ownership
RUN chown -R sentinel:sentinel /app && \
    chmod -R 750 /app

# Switch to non-root user
USER sentinel

# Container healthcheck
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:${PORT}/health || exit 1

EXPOSE 8000

ENTRYPOINT ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
