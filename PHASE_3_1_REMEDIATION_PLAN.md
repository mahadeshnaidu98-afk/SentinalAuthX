# SENTINELAUTH X — PHASE 3.1 REMEDIATION PLAN

**Date:** 2026-11-25  
**Target Milestone:** Remediate all Phase 3 Final Security Audit findings (SEC-P3-001 through SEC-P3-006) and verify Docker/deployment readiness.  
**Reference Audit:** [SENTINELAUTH_PHASE_3_FINAL_SECURITY_AUDIT.md](file:///Users/eswanthkumarreddy/Documents/SentinalAuth-main/SENTINELAUTH_PHASE_3_FINAL_SECURITY_AUDIT.md)

---

## 1. Findings & Affected Files

| Finding ID | Severity | Issue Summary | Affected Files |
|---|---|---|---|
| **SEC-P3-001** | HIGH | Live DB connection uses `postgres` (`BYPASSRLS`); policies target `authenticated` instead of `sentinel_api`, causing `sentinel_api` to see 0 rows even for own tenant; `get_db()` falls back to `None` when DB unconfigured. | `supabase/migrations/20261125040000_phase3_1_rls_and_tenant_context_hardening.sql`, `backend/app/db/session.py`, `backend/app/main.py`, `backend/app/repositories/*.py` |
| **SEC-P3-002** | MEDIUM | `set_tenant_context()` does not verify `organization_members` membership, accepts `NULL` `p_org_id`, grants `EXECUTE` to `PUBLIC`/`anon`, and `set_session_tenant_context()` silently catches exceptions and is not re-applied after mid-request `commit()`. | `supabase/migrations/20261125040000_phase3_1_rls_and_tenant_context_hardening.sql`, `backend/app/db/session.py`, `backend/app/auth.py`, `backend/app/services/oauth_service.py`, `backend/app/services/gate_service.py` |
| **SEC-P3-004** | MEDIUM | `SlidingWindowRateLimiter` uses single-process `collections.deque`; `rate_limit.py` and `logging_middleware.py` and `main.py` split `X-Forwarded-For` directly without `IPParser.extract_client_ip()`. | `backend/app/middleware/rate_limit.py`, `backend/app/middleware/logging_middleware.py`, `backend/app/main.py`, `backend/requirements.txt`, `docker-compose.yml` |
| **SEC-P3-003** | MEDIUM | No real GeoIP provider configured; `(0,0)` / `"Unknown"` not explicitly distinguished from provider unavailability/private IPs in `LocationModel` & `risk_engine.py`; Tor/VPN checks rely solely on static CIDRs without configurable feeds or freshness metadata. | `backend/app/services/location_service.py`, `backend/app/models.py`, `backend/app/risk_engine.py`, `backend/app/main.py` |
| **SEC-P3-005** | LOW | `backend/.env.example` omits Phase 3/3.1 configuration variables; startup configuration validation needs explicit checks for grant secrets, DB role, Redis, and GeoIP without leaking secret values. | `backend/.env.example`, `backend/app/main.py`, `backend/app/auth.py`, `backend/app/db/session.py` |
| **SEC-P3-006** | INFO | Clarify OAuth 2.0 Authorization Code + PKCE (RFC 7636) scope vs. OpenID Connect (OIDC). | `docs/OAUTH2_PKCE_INTEGRATION_GUIDE.md`, `README.md` |
| **Deployment** | OPS | Verify Docker availability, Dockerfile build/non-root/healthcheck, Redis container integration, and port exposure. | `Dockerfile`, `docker-compose.yml` |

---

## 2. Database Migration Strategy

1. **Preserve Existing Migrations & Production Data:** Do not rewrite previously applied migrations (`20261125020000_*`, `20261125030000_*`) or truncate/reset data.
2. **New Incremental Migration:** `supabase/migrations/20261125040000_phase3_1_rls_and_tenant_context_hardening.sql`
   - **Force RLS:** Execute `ALTER TABLE public.<table> FORCE ROW LEVEL SECURITY;` on all 15 `public` tables.
   - **Least-Privilege Grants:**
     - Revoke unnecessary table grants from `anon` and `PUBLIC`.
     - Revoke `UPDATE, DELETE, TRUNCATE` on `public.audit_logs` and `public.risk_assessments` from `sentinel_api`, `authenticated`, and `PUBLIC` (append-only enforcement).
     - Retain minimal per-table CRUD grants for `sentinel_api`.
   - **Hardened Tenant Context Procedures:**
     - `public.set_tenant_context(p_user_id uuid, p_org_id uuid)`:
       - Reject `NULL` arguments (`ERRCODE = '42501'`).
       - Verify active membership in `public.organization_members` (`user_id = p_user_id AND organization_id = p_org_id`).
       - On failure, call `clear_tenant_context()` and raise `42501`.
       - On success, set transaction-local (`is_local = true`) `request.jwt.claim.sub`, `request.jwt.claim.role`, `app.current_organization_id`, and `app.current_user_role`.
     - Revoke `EXECUTE` on `set_tenant_context` and `clear_tenant_context` from `PUBLIC`, `anon`, and `authenticated`; grant solely to `sentinel_api` and `postgres`.
   - **Restricted Internal Lookup Functions (`SECURITY DEFINER`, `EXECUTE` only for `sentinel_api`/`postgres`):**
     - `public.get_user_organizations_internal(p_user_id uuid)` for pre-context organization membership resolution.
     - `public.oauth_lookup_client_internal(p_client_id text)` and `public.oauth_lookup_code_internal(p_code text)` for pre-context OAuth2 PKCE client/code verification.
   - **Updated RLS Policies (`TO authenticated, sentinel_api`):**
     - Update all 15 public tables' policies so `sentinel_api` is subject to RLS (fixing the Phase 3 bug where `TO authenticated` caused `sentinel_api` to see 0 rows even for its own org) AND enforce `(current_user <> 'sentinel_api' OR organization_id = NULLIF(current_setting('app.current_organization_id', true), '')::uuid)` so missing/cleared context fails closed.

---

## 3. Implementation Sequence

1. **Step 1 — Migration & Database Session Layer:**
   - Author and apply `20261125040000_phase3_1_rls_and_tenant_context_hardening.sql` to live Supabase (project `hoptfiesjrpujeizmwdw`).
   - Update `backend/app/db/session.py`, `backend/app/auth.py`, `backend/app/repositories/*`, `backend/app/services/oauth_service.py`, `backend/app/services/gate_service.py`, and `backend/app/main.py` to:
     - Support `RUNTIME_DATABASE_URL` / `DATABASE_URL` without falling back to `postgres` or in-memory persistence in production.
     - Enforce `NOBYPASSRLS` runtime role validation on production startup and report role/`rolbypassrls` in `/health`.
     - Automatically invoke `set_session_tenant_context()` on tenant resolution, re-apply on new transactions via SQLAlchemy `after_begin` when mid-request commits occur, and fail closed if membership validation fails.
     - Explicitly sanitize pooled connections on checkin/close (`clear_tenant_context()`).
2. **Step 2 — Distributed Rate Limiting & Trusted Proxy IP Extraction:**
   - Add `redis>=5.0.0` to `backend/requirements.txt`.
   - Refactor `backend/app/middleware/rate_limit.py` with a Redis Lua-script sliding window store, safe fail-closed behavior (`503 Service Unavailable`) on Redis outage (or configurable `degraded_local`), and explicit dev-mode fallback.
   - Replace naive `X-Forwarded-For` splits in `rate_limit.py`, `logging_middleware.py`, and `main.py` with `IPParser.extract_client_ip()`.
3. **Step 3 — GeoIP & IP Reputation Hardening:**
   - Enhance `backend/app/models.py`, `backend/app/services/location_service.py`, `backend/app/risk_engine.py`, and `backend/app/main.py`:
     - Support `GEOIP_PROVIDER`, `GEOIP_HTTP_URL`, `GEOIP_API_KEY`, `MAXMIND_DB_PATH`.
     - Track `resolutionStatus` (`resolved`, `unknown`, `private_reserved`, `provider_unavailable`, `simulated`).
     - Reject `(0, 0)` and `"Unknown"` as genuine coordinates/locations in impossible-travel and unfamiliar-country checks.
     - Enforce explicit `TRUSTED_PROXY_CIDRS` configuration (`TRUST_PRIVATE_PROXIES`).
     - Support configurable Tor/VPN reputation feeds with validation, freshness timestamps, and fail-open location fallback (never block solely due to GeoIP unavailability).
4. **Step 4 — Configuration, Docs, and Docker Verification:**
   - Update `backend/.env.example`, `docs/OAUTH2_PKCE_INTEGRATION_GUIDE.md`, `docs/DATABASE_LEAST_PRIVILEGE_PLAN.md`, and `docker-compose.yml`.
   - Check Docker availability and run container verification if available (otherwise document exact blocker).
5. **Step 5 — Comprehensive Regression & Acceptance Testing:**
   - Add automated pytest suites covering least-privilege enforcement, tenant context abuse, pool isolation, Redis distributed rate limiting + Lua concurrency + Redis failure mode, GeoIP states, reputation feed staleness, and startup config validation.
   - Run full `pytest backend/tests`, `npm run test`, `npm run build`, `scripts/live_phase3_acceptance_test.py`, and `scripts/live_acceptance_test.py`.
6. **Step 6 — Final Security Acceptance Gate Report:**
   - Produce `SENTINELAUTH_PHASE_3_1_FINAL_ACCEPTANCE_REPORT.md` with evidence-based scorecard, remaining external setup checklist, and `PHASE_4_ENTRY_GATE`.

---

## 4. Rollback Plan

- **Database Rollback:**
  - All schema/policy/function changes live in a single additive/idempotent migration (`20261125040000`). If any regression occurs with `sentinel_api`, temporarily keeping `postgres` in `.env` preserves admin queries while a reverse SQL script restores prior `set_tenant_context` grants and prior policies without touching table data.
- **Application Rollback:**
  - Rate limiter supports `RATE_LIMIT_BACKEND=memory` for local troubleshooting; GeoIP defaults safely to `unknown` / `provider_unavailable` without blocking logins if unconfigured.
  - All existing Phase 1–3 API contracts and response schemas remain backwards compatible.
