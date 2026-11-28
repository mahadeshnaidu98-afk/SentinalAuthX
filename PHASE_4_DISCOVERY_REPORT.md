# SENTINELAUTH X — PHASE 4 DISCOVERY & ARCHITECTURE AUDIT REPORT

**Date:** 2026-11-26  
**Baseline:** Phase 3.1 VERIFIED (`189` backend pytest, `30` frontend Vitest, Docker `sentinelauth/api:v3.1.0` UID `10001`, `sentinel_api` `NOBYPASSRLS` + `FORCE RLS`, Redis distributed rate limiting, MaxMind GeoIP fixture, live Tor exit feed, `ES256` JWKS verification)  
**Audit Mode:** Strictly Read-Only (zero code, schema, threshold, or `.env` modifications)

---

## 1. Executive Summary

SentinelAuth X already implements a strong Zero-Trust authentication gatekeeper, deterministic risk engine, PostgreSQL multi-tenant RLS isolation, OAuth 2.0 PKCE provider, TOTP + recovery-code MFA, and containerized deployment. However, a code-level audit of backend, frontend, and infrastructure reveals **three structural gaps** where Phase 4 delivers high-value security and usability improvements without duplicating Phase 2/3 work or adding speculative ML:

1. **Adaptive Risk & Lockout Wiring Gaps:** `evaluate_authentication_gate` (`/api/v1/auth/gate`) hardcodes `isKnownDevice=True` ([main.py](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/backend/app/main.py#L527)), `RiskEvaluationResponse` hardcodes `isDevelopmentEngine=True` ([risk_engine.py](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/backend/app/risk_engine.py#L339)), and `LockoutRepository` is only checked during MFA challenge verification ([gate_service.py](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/backend/app/services/gate_service.py#L293)), not during `/api/v1/auth/gate` or `/api/v1/telemetry/failed-login`.
2. **Organization & RBAC Administration Gap:** `public.organization_members` stores `owner`, `admin`, `analyst`, and `viewer` roles, and `OrganizationRepository` exists, but `backend/app/main.py` has **zero** organization/member HTTP endpoints and **zero** RBAC role enforcement on mutating endpoints (a `viewer` can currently invoke policy, app, and device-revocation mutations at the API layer).
3. **Frontend-to-Backend Feature Parity Gap:** Six Phase 3 backend capability groups already exist and pass live tests—Protected Apps (`/api/v1/apps`), OAuth 2.0 PKCE (`/api/v1/oauth/*`), MFA Recovery Codes (`/api/v1/auth/recovery-codes/*`), Alert Triage (`/api/v1/alerts/{id}/assign|dismiss`), Unified Timeline (`/api/v1/activity/timeline`), and Report Exports (`/api/v1/reports/export`)—yet **none** are wired into [endpoints.ts](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/frontend/src/services/api/endpoints.ts) or the React dashboard. Meanwhile, [IntegrationsPage.tsx](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/frontend/src/features/integrations/IntegrationsPage.tsx) displays static cards.

---

## 2. Inventory of Existing Verified Capabilities

### 2.1 Backend (`backend/app/`)
- **Auth & Tenant Context ([auth.py](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/backend/app/auth.py)):** Dual `ES256` JWKS + `HS256` verification, strict algorithm allowlist, `iss`/`aud` validation, server-side membership resolution via `OrganizationRepository.get_user_organizations()`, and `verify_gate_access()` enforcing `X-Sentinel-Grant` HMAC-SHA256 tokens with session binding.
- **Deterministic Risk Engine ([risk_engine.py](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/backend/app/risk_engine.py)):** Base score (`10`), anonymous IP/VPN (`+35`), Tor exit (`+45`), unknown device (`+20`), failed-attempt velocity (`+15` to `+50`), anomalous country (`+25`), policy country whitelist (`+40`), unfamiliar country (`+25`), Haversine impossible travel (`> 900 km/h`, `>= 100 km`, `+50`), and `ENFORCE`/`MONITOR`/`CHALLENGE` policy modes.
- **Persistence & Gatekeeper:** 13 SQLAlchemy repositories (`alert`, `app`, `audit_log`, `challenge`, `device`, `grant`, `lockout`, `login_event`, `oauth`, `organization`, `policy`, `recovery_code`, `risk_assessment`), `GateService` (RFC 6238 TOTP, 10 single-use recovery codes, grant issuance & revocation), `OAuthService` (PKCE S256 + RFC 7662 introspection), `PolicyService`, `AlertService`, and `DeviceService`.
- **GeoIP & Threat Feeds ([location_service.py](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/backend/app/services/location_service.py)):** MaxMind `.mmdb` reader with thread-safe mtime reload, HTTP fallback, Null-Island `(0,0)` rejection, trusted reverse-proxy `IPParser.extract_client_ip()`, live Tor bulk exit list (`1,256` IPs), and configurable VPN feed parser.

### 2.2 Frontend (`frontend/src/`)
- **Routes ([router.tsx](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/frontend/src/app/router.tsx)):** Public landing/auth (`/`, `/login`, `/signup`, `/forgot-password`, `/auth/callback`) and protected SOC routes (`/dashboard`, `/dashboard/activity`, `/dashboard/risk-events`, `/dashboard/devices`, `/dashboard/policies`, `/dashboard/integrations`, `/dashboard/settings`).
- **Auth Flow ([auth.service.ts](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/frontend/src/services/auth/auth.service.ts), [client.ts](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/frontend/src/services/api/client.ts)):** Supabase session sign-in followed by `/api/v1/auth/gate` evaluation, `X-Sentinel-Grant` persistence via `apiClient.setAuthGrant()`, and TOTP challenge flow.

### 2.3 Infrastructure
- **PostgreSQL & RLS:** 15 `public` tables with `FORCE ROW LEVEL SECURITY`, `sentinel_api` (`NOBYPASSRLS`, `NOSUPERUSER`), append-only `audit_logs` and `risk_assessments`, SQLAlchemy `after_begin` context re-application.
- **Runtime & Deployment:** Multi-stage non-root `Dockerfile` (`sentinel`, UID `10001`), `docker-compose.yml` with internal-only `redis:7-alpine`, `no-new-privileges:true`, CPU/memory limits, and `/health` checks.

---

## 3. Evaluation of Original Adaptive Risk Engine Direction

| Original Direction Item | Status | Code Evidence & Actual Limitation |
|---|---|---|
| Deterministic, testable login-risk evaluation | **COMPLETE** | `evaluate_login_risk()` in `risk_engine.py` is deterministic and covered by unit tests. Limitation: `isDevelopmentEngine=True` is hardcoded on line 339. |
| Explainable risk decisions | **PARTIAL** | `triggeredFactors`, `triggeredReasons`, and `explanation` exist, but per-factor score contribution breakdown (e.g., factor weight %, policy threshold vs score margin, and baseline comparison) is not surfaced cleanly in UI/timeline. |
| Failed-login tracking & lockout | **INCOMPLETE** | `get_recent_failed_attempts` (15-min window) feeds risk score, and `LockoutRepository` exists in DB, **but** `/api/v1/auth/gate` and `/api/v1/telemetry/failed-login` never check or increment `account_lockouts`. |
| Device & location history integration | **INCOMPLETE** | `/api/v1/auth/gate` hardcodes `isKnownDevice=True` ([main.py#L527](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/backend/app/main.py#L527)) instead of checking `TrustedDeviceDB` trust/revocation state for the user/device fingerprint. |
| Policy enforcement | **COMPLETE (Core)** | `ENFORCE`, `MONITOR`, `CHALLENGE` modes and `allowed_countries` / custom thresholds work; lacks policy dry-run/simulation preview and RBAC guard on policy mutations. |
| Persistent security events & analytics | **PARTIAL** | Events and assessments persist in PostgreSQL, **but** `RiskAssessmentRepository.get_metrics()` loads all rows into Python memory without date-range filtering or SQL aggregation, and hardcodes `"activePolicies": 2` when empty ([risk_assessment_repository.py#L97](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/backend/app/repositories/risk_assessment_repository.py#L97)). |

---

## 4. Workstream Audit & Prioritized Feature Matrix

### Workstream A — Adaptive Risk Intelligence
1. **Real Device Trust Lookup in Gatekeeper (`P0`)**
   - *Existing:* `DeviceService` & `TrustedDeviceRepository` exist; `/api/v1/auth/gate` hardcodes `isKnownDevice=True`.
   - *Missing:* Lookup user's enrolled/revoked device fingerprint before `evaluate_login_risk()` so unrecognized or revoked devices actually add `UNKNOWN_DEVICE_WEIGHT (+20)`.
   - *User Value / Security Impact:* High — fixes silent bypass of device-trust scoring at the auth gate.
   - *Dependencies:* `TrustedDeviceRepository`, `DeviceService`. *Complexity:* Low-Medium.
   - *Tests:* Unit + integration tests verifying enrolled vs new vs revoked device scores in `/api/v1/auth/gate`.
2. **Account Lockout Integration in Gatekeeper & Failed-Login Telemetry (`P0`)**
   - *Existing:* `LockoutRepository` (`account_lockouts` table) used only in MFA challenge verification.
   - *Missing:* Check `LockoutRepository.is_account_locked()` in `/api/v1/auth/gate` and record failures in `/api/v1/telemetry/failed-login`; expose admin unlock endpoint.
   - *User Value / Security Impact:* High — stops credential stuffing at the primary gate.
   - *Dependencies:* `LockoutRepository`, `AuditLogRepository`. *Complexity:* Medium.
   - *Tests:* Brute-force lockout trigger, TTL expiry, admin unlock, and audit log tests.
3. **Environment-Aware Engine Flag & Historical Pattern Signals (`P2`)**
   - *Existing:* `isDevelopmentEngine=True` hardcoded; `last_event` + `known_countries` checked.
   - *Missing:* Set `isDevelopmentEngine` from `is_development_or_test_env()`; add deterministic unfamiliar-city / rapid-IP-churn factor without speculative ML.
   - *User Value / Security Impact:* Medium — accurate production telemetry and stronger anomaly detection.
   - *Dependencies:* `risk_engine.py`, `LoginEventRepository`. *Complexity:* Medium.
   - *Tests:* Deterministic unit tests for new signals and `isDevelopmentEngine=False` in production.

### Workstream B — Explainable Security
4. **Unified Security Timeline & Alert Triage UI Wiring (`P1`)**
   - *Existing:* Backend `/api/v1/activity/timeline`, `/api/v1/alerts/{id}/assign`, `/api/v1/alerts/{id}/dismiss` exist and pass live tests.
   - *Missing:* Frontend endpoints, React Query hooks, and SOC UI controls for alert assign/dismiss and chronological incident timeline.
   - *User Value / Security Impact:* High — turns passive alerts into actionable SOC incident response.
   - *Dependencies:* `endpoints.ts`, `RiskEventsPage.tsx`. *Complexity:* Medium.
   - *Tests:* Vitest component & API client tests for triage actions and timeline rendering.
5. **Structured Risk Factor Breakdown & Decision Explanation UI (`P2`)**
   - *Existing:* `triggeredFactors` and `explanation` returned by API.
   - *Missing:* Visual score-contribution breakdown bar (Base + per-factor weights vs policy thresholds) in `RiskEventsPage` / `LoginActivityPage`.
   - *User Value / Security Impact:* Medium — clear allow/challenge/block auditability for operators.
   - *Dependencies:* Existing risk-event API contract. *Complexity:* Low.
   - *Tests:* Vitest rendering tests for factor breakdown and threshold markers.

### Workstream C — Organization Security
6. **API-Layer RBAC Enforcement (`owner`, `admin`, `analyst`, `viewer`) (`P0`)**
   - *Existing:* `organization_members.role` stored in DB and returned by `OrganizationRepository`, but unused in `main.py`.
   - *Missing:* `require_role([...])` FastAPI dependency enforcing least-privilege per route (e.g., `viewer` read-only, `analyst` alert triage, `admin`/`owner` policies, apps, devices, members).
   - *User Value / Security Impact:* Critical — closes intra-tenant privilege escalation.
   - *Dependencies:* `auth.py`, `OrganizationRepository`. *Complexity:* Medium.
   - *Tests:* Role-matrix pytest suite verifying `403` for `viewer` on all mutating routes.
7. **Organization & Member Management API + Frontend Org Switcher (`P1`)**
   - *Existing:* `OrganizationRepository` in backend; `X-Organization-Id` header supported by backend but not sent by frontend `ApiClient`.
   - *Missing:* `GET /api/v1/organizations`, `GET/POST/PATCH/DELETE /api/v1/organizations/{org_id}/members`, and frontend org switcher + member role management in `SettingsPage`.
   - *User Value / Security Impact:* High — enables multi-org administration without direct SQL.
   - *Dependencies:* RBAC dependency (Item 6), `OrganizationRepository`. *Complexity:* Medium-High.
   - *Tests:* Cross-tenant isolation + owner-protection tests + frontend Vitest tests.

### Workstream D — Security Analytics
8. **SQL-Aggregated Security Analytics & Time-Windowed Metrics (`P1`)**
   - *Existing:* `RiskAssessmentRepository.get_metrics()` loads all rows into Python and hardcodes `activePolicies: 2` on empty DB.
   - *Missing:* SQL `COUNT`/`AVG`/`GROUP BY` queries, configurable window (`7d`/`30d`/`90d`), top-triggered-factors & top-risky-countries summaries, and accurate active policy count.
   - *User Value / Security Impact:* Medium-High — prevents OOM/slowdowns as event volume grows and improves SOC visibility.
   - *Dependencies:* `RiskAssessmentRepository`, `PolicyRepository`, `DashboardOverview.tsx`. *Complexity:* Medium.
   - *Tests:* Backend unit tests with multi-day fixtures + frontend chart rendering tests.
9. **Report Export UI Integration (JSON / CSV) (`P2`)**
   - *Existing:* Backend `GET /api/v1/reports/export?format=json|csv` exists.
   - *Missing:* Download buttons and format selector in frontend dashboard/activity pages.
   - *User Value / Security Impact:* Medium — immediate compliance & audit export capability.
   - *Dependencies:* `endpoints.ts`, `DashboardOverview` / `LoginActivityPage`. *Complexity:* Low.
   - *Tests:* Vitest trigger + download handling test.

### Workstream E — Integration & Usability
10. **Protected Applications & OAuth 2.0 PKCE Onboarding UI (`P1`)**
    - *Existing:* Backend `/api/v1/apps` (`GET`, `POST`, `DELETE`) and `/api/v1/oauth/*` exist; `IntegrationsPage.tsx` shows static cards.
    - *Missing:* Live Protected Apps table, app registration modal (with one-time `clientSecret` copy), callback URL management, and OAuth PKCE quick-start snippet in `IntegrationsPage.tsx`.
    - *User Value / Security Impact:* High — makes SentinelAuth X usable as an identity gatekeeper for external apps.
    - *Dependencies:* `endpoints.ts`, RBAC (`admin`/`owner`). *Complexity:* Medium.
    - *Tests:* Vitest tests for app creation, secret display once, and deletion.
11. **MFA Recovery Codes & Active Grant Management UI (`P1`)**
    - *Existing:* Backend `/api/v1/auth/recovery-codes/generate|verify` and `/api/v1/auth/session/revoke` exist; frontend `SettingsPage.tsx` lacks them.
    - *Missing:* Recovery-code generation modal in `SettingsPage.tsx`, recovery-code fallback input on MFA challenge screen, and active Sentinel grant status/revocation button.
    - *User Value / Security Impact:* High — prevents operator lockout and exposes session revocation.
    - *Dependencies:* `auth.service.ts`, `SettingsPage.tsx`. *Complexity:* Medium.
    - *Tests:* Vitest tests for recovery-code generation and session revocation.
12. **Production GeoLite2 & Documentation Polish (`P3`)**
    - *Existing:* `docs/GEOIP_SETUP.md`, `docs/OAUTH2_PKCE_INTEGRATION_GUIDE.md`, `docs/INCIDENT_RESPONSE_AND_MONITORING.md`.
    - *Missing:* Update API integration docs for RBAC, org endpoints, and frontend onboarding workflow.
    - *User Value / Security Impact:* Low-Medium. *Complexity:* Low.
