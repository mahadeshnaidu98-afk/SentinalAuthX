# SENTINELAUTH X — PHASE 4 IMPLEMENTATION ROADMAP

**Date:** 2026-11-26  
**Prerequisite:** Phase 3.1 VERIFIED (`PHASE_4_ENTRY_GATE = UNLOCKED`)  
**Constraint:** Preserve all Phase 1–3.1 security controls (`sentinel_api`, `FORCE RLS`, `ES256` JWKS, Redis fail-closed rate limiting, MaxMind GeoIP, live Tor feed, non-root Docker UID `10001`).

---

## 1. Workstreams & Prioritized Implementation Sequence

| Order | Milestone | Workstreams Covered | Priority | Estimated Complexity |
|---|---|---|---|---|
| **M1** | **Gatekeeper & RBAC Security Hardening** *(VERIFIED)* | Workstream A (Items 1–2) + Workstream C (Item 6) | **P0** | Medium (2–3 days) |
| **M2** | **Organization Admin & Protected App Onboarding** | Workstream C (Item 7) + Workstream E (Items 10–11) | **P1** | Medium-High (3–4 days) |
| **M3** | **Explainable SOC Triage & Time-Windowed Analytics** | Workstream B (Items 4–5) + Workstream D (Items 8–9) | **P1 / P2** | Medium (2–3 days) |
| **M4** | **Deterministic Risk Refinements & Integration Docs** | Workstream A (Item 3) + Workstream E (Item 12) | **P2 / P3** | Low-Medium (1–2 days) |

---

## 2. Detailed Milestone Breakdown & Dependencies

### Milestone 1 (P0) — Gatekeeper & RBAC Security Hardening *(Recommended First Milestone)*
- **Scope:**
  1. Replace hardcoded `isKnownDevice=True` in `/api/v1/auth/gate` ([main.py#L527](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/backend/app/main.py#L527)) with real `DeviceService` / `TrustedDeviceRepository` lookup scoped to `(organization_id, user_id, device_fingerprint)`.
  2. Wire `LockoutRepository.is_account_locked()` into `/api/v1/auth/gate` and `LockoutRepository.record_failure()` into `/api/v1/telemetry/failed-login`, plus an admin unlock endpoint (`POST /api/v1/auth/lockouts/{user_id}/unlock`) audited in `audit_logs`.
  3. Implement `require_organization_role(allowed_roles)` in `backend/app/auth.py` and enforce it on all mutating endpoints (`policies`, `apps`, `devices`, `alerts`, `lockouts`).
- **Dependencies:** Existing `OrganizationRepository`, `TrustedDeviceRepository`, `LockoutRepository` (no schema changes required).
- **Testing Requirements:**
  - Pytest role-matrix suite (`viewer`, `analyst`, `admin`, `owner`) across all mutating endpoints.
  - Pytest tests for enrolled vs unknown vs revoked device in `/api/v1/auth/gate`.
  - Pytest tests for brute-force lockout trigger, `423`/`403` gate rejection, expiry, and admin unlock.

### Milestone 2 (P1) — Organization Admin, MFA Recovery & Protected App Onboarding
- **Scope:**
  1. Add Organization & Member endpoints (`GET /api/v1/organizations`, `GET/POST/PATCH/DELETE /api/v1/organizations/{org_id}/members`) with owner-demotion protection and audit logging.
  2. Wire `X-Organization-Id` switcher into frontend `ApiClient` ([client.ts](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/frontend/src/services/api/client.ts)) and `AppHeader`/`SettingsPage`.
  3. Wire Phase 3 `/api/v1/apps` into [IntegrationsPage.tsx](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/frontend/src/features/integrations/IntegrationsPage.tsx) (app list, register modal, one-time secret display, delete, PKCE snippet).
  4. Wire `/api/v1/auth/recovery-codes/generate` and `/api/v1/auth/session/revoke` into [SettingsPage.tsx](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/frontend/src/features/settings/SettingsPage.tsx), plus recovery-code fallback in the MFA challenge UI.
- **Dependencies:** Milestone 1 RBAC dependency (`require_organization_role`), existing Phase 3 backend endpoints.
- **Testing Requirements:**
  - Backend pytest for org membership CRUD, cross-tenant isolation, and last-owner guard.
  - Frontend Vitest suites for `IntegrationsPage`, `SettingsPage`, and `ApiClient` org-header propagation.

### Milestone 3 (P1 / P2) — Explainable SOC Triage & Time-Windowed Analytics
- **Scope:**
  1. Refactor `RiskAssessmentRepository.get_metrics()` ([risk_assessment_repository.py](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/backend/app/repositories/risk_assessment_repository.py#L77)) to use SQL aggregation (`func.count`, `func.avg`, `GROUP BY`), support `?window=7d|30d|90d`, compute real `activePolicies` count, and return top triggered factors and top countries.
  2. Wire `/api/v1/activity/timeline`, `/api/v1/alerts/{id}/assign`, `/api/v1/alerts/{id}/dismiss`, and `/api/v1/reports/export` into [endpoints.ts](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/frontend/src/services/api/endpoints.ts) and SOC dashboard pages.
  3. Add per-factor score breakdown bar in `RiskEventsPage` / `LoginActivityPage`.
- **Dependencies:** Milestone 1 RBAC (`analyst`+ for alert triage).
- **Testing Requirements:**
  - Backend pytest for SQL-aggregated metrics across `7d`/`30d`/`90d` windows and empty-DB edge cases.
  - Frontend Vitest tests for alert triage actions, timeline view, and JSON/CSV export triggers.

### Milestone 4 (P2 / P3) — Deterministic Risk Refinements & Documentation Polish
- **Scope:**
  1. Replace hardcoded `isDevelopmentEngine=True` in [risk_engine.py](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/backend/app/risk_engine.py#L339) with environment-aware check (`is_development_or_test_env()`).
  2. Add deterministic unfamiliar-city / rapid-IP-churn factor (when `last_event` is within a short window from a different city/IP without triggering impossible travel, strictly preserving existing thresholds).
  3. Update `docs/` for RBAC roles, organization APIs, and frontend app onboarding.
- **Dependencies:** Milestones 1–3 complete.
- **Testing Requirements:**
  - Deterministic unit tests for new risk factor and `isDevelopmentEngine` production flag.
  - Full Phase 2.5, Phase 3, Docker, Redis, GeoIP, and Threat Feed regression run.

---

## 3. Cross-Cutting Risks & Mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Existing tests expect `isKnownDevice=True` or `viewer` access in dev | Regression in Phase 2.5 / Phase 3 suites | Seed/enroll test device or keep explicit `isSimulation` behavior well-tested; run full 189+ pytest and live acceptance suites after M1. |
| RLS policies on `organization_members` under `sentinel_api` | Member CRUD blocked by RLS if policy only allows `SELECT` | Audit existing RLS policies on `organization_members` before M2 and add additive migration if `INSERT`/`UPDATE`/`DELETE` policies for `owner`/`admin` are needed. |
| SQL aggregation differences between SQLite (unit tests) and PostgreSQL (prod) | Query failures in live Supabase | Use standard SQLAlchemy `func.count`/`func.avg`/`case` expressions compatible with both SQLite and PostgreSQL, and verify against live Supabase. |
