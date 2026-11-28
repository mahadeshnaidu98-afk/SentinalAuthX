# SentinelAuth X — Backend Service (FastAPI)

## Overview
This directory contains the lightweight, production-oriented **FastAPI** backend for SentinelAuth X, delivering real-time adaptive risk evaluation, service health monitoring, and security telemetry endpoints.

## Architectural Boundaries
- **Port**: `http://localhost:8000` (configurable via `VITE_API_BASE_URL` in `frontend/.env`)
- **CORS**: Configured for local development origins (`http://localhost:5173`, `http://127.0.0.1:5173`, `http://localhost:3000`).
- **Authentication**: Integrates with Supabase Auth session tokens passed as HTTP `Authorization: Bearer <token>` headers.
- **Explainability**: Implements a transparent, deterministic development risk-scoring function using contextual telemetry signals (IP reputation, hardware fingerprint, velocity, anomalous geography). Detections are clearly disclosed as developmental simulations without simulating fake production guarantees.

## Endpoints Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` / `/api/v1/health` | Returns real-time health status, service identifier, and UTC timestamp. |
| `GET` | `/api/v1/version` | Returns service version and engine metadata. |
| `POST` | `/api/v1/risk/evaluate` | Evaluates contextual login signals (`ipAddress`, `device`, `isKnownDevice`, `isVpnOrTor`, `failedAttempts`) and returns integer risk score (0-100), severity, and recommended action. |
| `GET` | `/api/v1/risk/events` | Audit stream of suspicious risk events. |
| `GET` | `/api/v1/activity/metrics` | Dashboard summary metrics and risk distribution. |
| `GET` | `/api/v1/policies` | Active adaptive zero-trust security policies. |

## Quick Start & Execution

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Start the Server
From the repository root:
```bash
python -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000 --reload
```
Or from inside `backend/`:
```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 3. Run Automated Tests
```bash
pytest backend/tests
```
