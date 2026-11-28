# SENTINELAUTH X — PHASE 4 ACCEPTANCE CRITERIA

**Date:** 2026-11-26  
**Scope:** Mandatory verification gates required to mark Phase 4 `VERIFIED`.

---

## 1. Milestone Acceptance Criteria

### M1 — Gatekeeper & RBAC Security Hardening (P0)
- [x] `/api/v1/auth/gate` resolves device trust dynamically from `TrustedDeviceRepository` (never hardcodes `isKnownDevice=True`).
- [x] Unrecognized or revoked device fingerprints increase risk score by `UNKNOWN_DEVICE_WEIGHT` (`+20`).
- [x] `/api/v1/auth/gate` rejects locked accounts (`LockoutRepository.is_account_locked`) with HTTP `423` and records an audit event on lockout.
- [x] `/api/v1/telemetry/failed-login` increments `LockoutRepository` failure counters and locks accounts upon threshold breach.
- [x] Admin unlock endpoint (`POST /api/v1/auth/lockouts/{user_id}/unlock`) requires `admin`/`owner` role and writes to `audit_logs`.
- [x] RBAC enforcement rejects `viewer` on all mutating endpoints (`403 Forbidden`) and restricts `analyst` to read + alert triage.

### M2 — Organization Admin, MFA Recovery & Protected App Onboarding (P1)
- [ ] `GET /api/v1/organizations` returns only organizations where the authenticated actor holds an active membership.
- [ ] Organization member CRUD (`GET/POST/PATCH/DELETE`) enforces `owner`/`admin` RBAC, prevents removing/demoting the last `owner`, and enforces cross-tenant isolation.
- [ ] Frontend `ApiClient` propagates `X-Organization-Id` and allows switching active organization in the UI.
- [ ] `IntegrationsPage.tsx` lists, registers, and deletes Protected Apps via `/api/v1/apps` and displays `clientSecret` once on creation.
- [ ] `SettingsPage.tsx` supports generating MFA recovery codes (`/api/v1/auth/recovery-codes/generate`) and revoking the active Sentinel grant (`/api/v1/auth/session/revoke`).

### M3 — Explainable SOC Triage & Time-Windowed Analytics (P1 / P2)
- [ ] `RiskAssessmentRepository.get_metrics()` uses SQL aggregation (no full-table Python load), supports `7d`/`30d`/`90d` windows, and returns real `activePolicies` count.
- [ ] Frontend SOC UI supports alert assignment (`/assign`), dismissal (`/dismiss`), unified timeline (`/api/v1/activity/timeline`), and JSON/CSV export (`/api/v1/reports/export`).
- [ ] Risk event detail view renders per-factor score breakdown against active policy thresholds.

### M4 — Deterministic Risk Refinements & Documentation (P2 / P3)
- [ ] `RiskEvaluationResponse.isDevelopmentEngine` reflects `is_development_or_test_env()` (`False` when `APP_ENV=production`).
- [ ] Deterministic unfamiliar-city / IP-churn signal tested without modifying existing Phase 2.5/3 thresholds.
- [ ] Updated developer & operator documentation reviewed and accurate.

---

## 2. Non-Regression & Security Invariants (Mandatory for Final Sign-Off)

- [ ] **Restricted DB Role:** `sentinel_api` (`NOBYPASSRLS`, `NOSUPERUSER`) with `FORCE ROW LEVEL SECURITY` preserved on all tables.
- [ ] **JWT & Grant Separation:** `ES256` JWKS verification + `SENTINEL_GRANT_SECRET_CURRENT` separation preserved; zero `InsecureKeyLengthWarning`.
- [ ] **Rate Limiting:** Redis sliding-window rate limiting with `RATE_LIMIT_FAIL_MODE=closed` preserved.
- [ ] **Container Security:** Docker `sentinelauth/api` builds cleanly, runs as non-root `sentinel` (`UID 10001`), excludes `.env`, and passes `/health`.
- [ ] **Full Test & Live Suites:**
  - Backend pytest suite passes (`>= 189` baseline + all new Phase 4 tests, `0` failures).
  - Frontend Vitest suite passes (`>= 30` baseline + new Phase 4 tests, `0` failures) and `npm run build` succeeds.
  - Phase 2.5 (`9/9`), Phase 3 (`6/6`), Redis (`8/8`), GeoIP (`4/4`), and Threat Feed (`3/3`) live acceptance suites pass.
