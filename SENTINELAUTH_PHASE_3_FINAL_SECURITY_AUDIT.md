# SENTINELAUTH X — PHASE 3 FINAL SECURITY & INTEGRATION AUDIT

**Audit Date:** November 25, 2026  
**Auditor Role:** Principal Application Security Engineer, Independent Verification Specialist  
**Target System:** SentinelAuth X (Phase 3 Production Hardening Baseline)  
**Database Infrastructure:** Supabase PostgreSQL 17.11 (Project ID: `hoptfiesjrpujeizmwdw`, Session Pooler)  
**Classification:** Independent Security Verification & Acceptance Report  

---

## A. EXECUTIVE SUMMARY

An independent security, architectural, and live integration audit of **SentinelAuth X** was performed following the Phase 3 implementation. The evaluation inspected the core authorization gatekeeper, database least privilege, Row-Level Security (RLS) enforcement, OAuth 2.0 PKCE flow, external university portal integration, session and grant cryptographic integrity, rate limiting, logging/telemetry, and automated regression test suites.

### Audit Result & Highlights

1. **Gatekeeper Cryptographic Integrity (VERIFIED):** The HMAC-SHA256 authorization grant system (`X-Sentinel-Grant`) enforces dual-key rotation (`SENTINEL_GRANT_SECRET_CURRENT` and `SENTINEL_GRANT_SECRET_PREVIOUS`), versioning (`v: 1`), short-lived expiration (300 seconds), session binding (user ID + token SHA-256 hash), cross-tenant isolation, cross-user theft prevention, and active session revocation. Direct access attempts, tampered signatures, and forged grants are strictly blocked with HTTP 403 Forbidden.
2. **Multi-Factor Authentication & Lockout (VERIFIED):** Step-up challenge enforcement operates cleanly. RFC 6238 TOTP validation is single-use (replay attacks blocked), recovery codes are stored as single-use SHA-256 hashes, and progressive account lockout triggers after 5 failed challenge attempts for a 15-minute lockout window.
3. **OAuth 2.0 PKCE Protocol (VERIFIED):** RFC 7636 Authorization Code flow with S256 PKCE is implemented and verified end-to-end. Authorization codes are cryptographically bound, single-use, and expire in 10 minutes. Exact redirect URI validation and state preservation prevent authorization code injection and open redirection. The sample university portal genuinely integrates with SentinelAuth X via HTTP client calls (`httpx`).
4. **Tenant Isolation at API Layer (VERIFIED):** API endpoints strictly enforce organization boundaries for policies, alerts, activity metrics, timelines, and audit report exports. A user belonging to Organization Alpha cannot access, inspect, or export records belonging to Organization Beta.
5. **Database Least Privilege & RLS (PARTIALLY VERIFIED):** The unprivileged `sentinel_api` role (`rolbypassrls = False`) was created in PostgreSQL. However, the runtime application connection string in `backend/.env` connects as the superuser `postgres` role (`rolbypassrls = True`). Furthermore, `set_session_tenant_context` in `backend/app/db/session.py` is never called by request handlers, meaning PostgreSQL database-level RLS policies are bypassed at runtime.
6. **Rate Limiting & Infrastructure (PARTIALLY VERIFIED):** Sliding-window rate limiting is functional on sensitive endpoints (`/api/v1/auth/gate`, `/api/v1/auth/challenge/verify`, `/api/v1/oauth/token`). However, state is stored purely in-memory (`collections.deque` with `threading.Lock`) and does not share state across distributed worker processes. IP resolution in the rate limiting middleware relies on `X-Forwarded-For` splitting rather than the secure right-to-left proxy traversal implemented in `IPParser`.
7. **Regression Test Suites (VERIFIED):**
   - **Backend (Pytest):** 134 passed, 0 failed (1.29s).
   - **Frontend (Vitest):** 30 passed, 0 failed across 8 suites (1.98s).
   - **Frontend Production Build (Vite):** Successful clean build (2.37s).
   - **Phase 3 Live Acceptance (Supabase):** 6 passed, 0 failed (26.24s).
   - **Phase 2.5 Live Acceptance (Supabase):** 9 passed, 0 failed (23.32s).

### Production Readiness Verdict

```
================================================================================
VERDICT: CONDITIONALLY READY
================================================================================
```

SentinelAuth X has achieved all core security objectives, demonstrating active authentication gatekeeping, strong cryptographic verification, and strict API-level tenant isolation. No critical vulnerabilities (such as remote code execution, SQL injection, or unauthenticated access bypass) were identified. 

However, it is marked **CONDITIONALLY READY** rather than fully production ready due to two architectural requirements that must be resolved prior to internet-facing production deployment:
1. Migrating the production database connection string from the superuser `postgres` role to the unprivileged `sentinel_api` role, and calling `set_session_tenant_context` upon session acquisition so RLS serves as defense-in-depth.
2. Transitioning the in-memory rate limiter to a distributed store (e.g., Redis) to prevent bypasses across horizontal application workers.

---

## B. VERIFICATION SCORECARD

| Area | Status | Evidence | Remaining Issues |
|---|---|---|---|
| **Database least privilege** | **PARTIALLY VERIFIED** | PostgreSQL query confirms role `sentinel_api` exists with `rolcanlogin=True` and `rolbypassrls=False`. However, `backend/.env` connects as `postgres.hoptfiesjrpujeizmwdw` (`rolbypassrls=True`). | Runtime `DATABASE_URL` must be updated with `sentinel_api` credentials in production. |
| **RLS and tenant isolation** | **PARTIALLY VERIFIED** | All 15 public tables have `rowsecurity=True`. Live tests verify Alpha/Beta isolation via application logic. However, RLS policies are bypassed because the connection role is `postgres` and `set_session_tenant_context()` is never invoked by endpoint handlers. Also, `set_tenant_context()` lacks server-side membership validation. | Call `set_session_tenant_context()` on DB sessions; restrict `set_tenant_context()` execution grants and add membership validation. |
| **GeoIP and IP reputation** | **PARTIALLY VERIFIED** | `location_service.py` handles private/loopback filtering (`is_private`, `is_loopback`) and right-to-left proxy traversal. However, `GEOIP_HTTP_URL` and `MAXMIND_DB_PATH` are unset in `backend/.env`. Tor and VPN detection rely strictly on static CIDR lists (`STATIC_TOR_EXIT_SUBNETS`, `STATIC_DATACENTER_VPN_SUBNETS`). | Configure real external GeoIP provider API or MaxMind database; connect dynamic threat intelligence feeds. |
| **OAuth2 and PKCE** | **VERIFIED** | RFC 7636 Authorization Code flow with S256 PKCE verified end-to-end. Single-use auth codes with 10-minute expiry; exact redirect URI matching; state validation; token expiration and audience validation verified. | None for OAuth 2.0 PKCE core flow. OpenID Connect (OIDC) is intentionally not implemented. |
| **External application integration** | **VERIFIED** | Sample portal (`examples/sample_portal/sample_portal.py`) genuinely invokes SentinelAuth X via `httpx`, performs PKCE challenge generation, handles authorization callback, exchanges code for access token, and calls `/api/v1/policies`. Inactive applications (`is_active=False`) are rejected. | None. Production portals will configure client registration credentials. |
| **Authentication and MFA** | **VERIFIED** | RFC 6238 TOTP step-up challenges enforce single-use consumption (replay attacks return 403). Recovery codes are hashed with SHA-256 and invalidated upon use. Progressive account lockout locks account for 15 minutes after 5 consecutive failed attempts. | Insecure HMAC key length warning in `pyjwt` when using secrets < 32 bytes (resolved by provisioning 32+ byte keys). |
| **Session and grant security** | **VERIFIED** | Dual-key HMAC-SHA256 rotation verified. Grants expire in 300s. Grants cryptographically bound to `user_id` and SHA-256 hash of bearer token. Tampered grants, cross-tenant grants, and cross-user grant thefts rejected. Session revocation actively invalidates grants via `/api/v1/auth/session/revoke`. BLOCK decisions return HTTP 403. | None. |
| **Rate limiting** | **PARTIALLY VERIFIED** | `SlidingWindowRateLimiter` enforces limits on `/api/v1/auth/gate` (10/min), `/api/v1/auth/challenge/verify` (5/min), and `/api/v1/oauth/token` (20/min). HTTP 429 returns `Retry-After` header. However, implementation is single-instance in-memory (`collections.deque`), and `rate_limit.py` parses `X-Forwarded-For` without proxy CIDR verification. | Deploy Redis/Dragonfly for distributed rate limiting; reuse `IPParser.extract_client_ip` in `RateLimitMiddleware`. |
| **Security headers and logging** | **VERIFIED** | Strict headers present on all responses: `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'self'`, `Referrer-Policy: strict-origin-when-cross-origin`. Correlation ID `X-Request-ID` generated/propagated. Sensitive secrets redacted from structured logs. | None. |
| **Alerts and audit exports** | **VERIFIED** | Alert lifecycle (`new` -> `investigating` -> `resolved` / `dismissed`) functions correctly. `public.audit_logs` has append-only RLS policies (no UPDATE/DELETE). CSV and JSON audit export endpoints strictly enforce tenant boundary filtering and require valid grants. | None. |
| **Docker and deployment** | **PARTIALLY VERIFIED** | Static audit of `Dockerfile` confirms multi-stage build, unprivileged user `sentinel` (UID 10001), healthcheck configured, no hardcoded secrets. However, Docker daemon is not installed on the audit machine (`zsh: command not found: docker`), preventing runtime image testing. `.env.example` lacks Phase 3 configuration keys. | Install Docker daemon on host for image testing; update `.env.example` with Phase 3 configuration variables. |
| **Backend regression tests** | **VERIFIED** | `pytest backend/tests` executed cleanly: **134 passed, 0 failed** in 1.29s. | None. |
| **Frontend regression tests** | **VERIFIED** | `npm run test` executed cleanly: **30 passed, 0 failed** across 8 test suites in 1.98s. `npm run build` completed successfully in 2.37s with zero errors. | None. |
| **Live acceptance tests** | **VERIFIED** | `scripts/live_phase3_acceptance_test.py` (**6/6 passed** in 26.24s) and `scripts/live_acceptance_test.py` (**9/9 passed** in 23.32s) against live Supabase PostgreSQL (`aws-0-ap-northeast-2.pooler.supabase.com`). | None. |

---

## C. SECURITY FINDINGS

### SEC-P3-001: Live Database Connection Uses Privileged `postgres` Role (Bypassing RLS)
- **Severity:** HIGH
- **Affected Component:** `backend/app/db/session.py`, `backend/.env`
- **Evidence:**
  1. Inspecting PostgreSQL role attributes via direct query on Supabase:
     ```sql
     SELECT rolname, rolsuper, rolcanlogin, rolbypassrls FROM pg_roles WHERE rolname IN ('sentinel_api', 'postgres');
     ```
     Result:
     - `sentinel_api`: `rolsuper = False`, `rolcanlogin = True`, `rolbypassrls = False`
     - `postgres`: `rolsuper = False`, `rolcanlogin = True`, `rolbypassrls = True`
  2. Inspecting the active connection in `backend/.env`: The connection string connects as `postgres.hoptfiesjrpujeizmwdw`.
  3. Inspecting endpoint execution in `backend/app/main.py`: The helper `set_session_tenant_context` defined in `backend/app/db/session.py:180` is never invoked by FastAPI route handlers or middleware.
- **Actual Security Impact:**
  Because the backend connects as a role with `rolbypassrls = True`, PostgreSQL engine-level Row-Level Security policies are completely bypassed. Tenant isolation currently relies solely on application-level `WHERE organization_id = ...` queries. If an application logic bug or developer omission occurs, the database will not act as a defensive backstop.
- **Recommended Remediation:**
  1. Set password for `sentinel_api` and configure `DATABASE_URL` in production to authenticate as `sentinel_api`.
  2. Implement an automatic session listener or FastAPI dependency that calls `set_session_tenant_context(session, user_id, organization_id)` on every acquired database session before queries run.

---

### SEC-P3-002: Stored Procedure `set_tenant_context` Lacks Membership Check & Has Overbroad EXECUTE Permissions
- **Severity:** MEDIUM
- **Affected Component:** PostgreSQL migration `003_phase3_hardening.sql`, Stored Procedure `public.set_tenant_context`
- **Evidence:**
  Inspecting the procedure definition in `003_phase3_hardening.sql:47-68`:
  ```sql
  CREATE OR REPLACE FUNCTION public.set_tenant_context(p_user_id UUID, p_org_id UUID)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$
  BEGIN
      PERFORM set_config('app.current_user_id', p_user_id::text, true);
      PERFORM set_config('app.current_org_id', p_org_id::text, true);
  END;
  $$;
  GRANT EXECUTE ON FUNCTION public.set_tenant_context TO authenticated, anon, PUBLIC;
  ```
- **Actual Security Impact:**
  1. The function does not query `public.organization_members` to verify that `p_user_id` is an active member of `p_org_id`.
  2. The function is executable by `PUBLIC` and `anon`. While the backend currently bypasses RLS via the `postgres` role, any direct Supabase client or lower-privileged connection could execute this function to set arbitrary session variables.
- **Recommended Remediation:**
  1. Add a membership check inside `set_tenant_context`:
     ```sql
     IF NOT EXISTS (
         SELECT 1 FROM public.organization_members 
         WHERE user_id = p_user_id AND organization_id = p_org_id AND status = 'active'
     ) THEN
         RAISE EXCEPTION 'User % is not an active member of organization %', p_user_id, p_org_id;
     END IF;
     ```
  2. Revoke execute permissions from `PUBLIC` and `anon`, granting it only to `sentinel_api`.

---

### SEC-P3-003: Unconfigured External GeoIP Provider & Static Threat Intel Feeds
- **Severity:** MEDIUM
- **Affected Component:** `backend/app/services/location_service.py`, `backend/.env`
- **Evidence:**
  1. In `backend/.env`, neither `GEOIP_HTTP_URL` nor `MAXMIND_DB_PATH` is configured.
  2. Inspecting `GeoIPService.lookup_ip()` in `location_service.py:101-140`: When external providers are absent, public IP addresses default to coordinates `(0.0, 0.0)` and country `"Unknown"`.
  3. Inspecting `TorExitNodeFeed` and `VPNDataCenterFeed` in `location_service.py:180-235`: Known Tor exit nodes and datacenter VPNs are hardcoded to static CIDR lists (`STATIC_TOR_EXIT_SUBNETS`, `STATIC_DATACENTER_VPN_SUBNETS`) rather than syncing with dynamic threat intelligence feeds.
- **Actual Security Impact:**
  In a real deployment, public login attempts from unfamiliar cities or countries will not trigger geographic anomaly or impossible travel risk scoring unless a genuine GeoIP database/API is configured. Attacks originating from fresh Tor exit nodes or commercial VPNs outside the static list will evade reputation flags.
- **Recommended Remediation:**
  1. Provide a MaxMind GeoLite2/GeoIP2 database path (`MAXMIND_DB_PATH`) or HTTP API service URL (`GEOIP_HTTP_URL`) in production.
  2. Implement an automated background task (e.g., scheduled hourly cron) to pull live Tor exit node directory lists from `check.torproject.org` and commercial VPN ASN feeds.

---

### SEC-P3-004: Single-Instance In-Memory Rate Limiting & Spoofable Header in Rate Limiter
- **Severity:** MEDIUM
- **Affected Component:** `backend/app/middleware/rate_limit.py`
- **Evidence:**
  1. `SlidingWindowRateLimiter` maintains requests in `self._windows: Dict[str, deque]` guarded by a `threading.Lock`. State is strictly local to the Python process memory.
  2. In `RateLimitMiddleware.dispatch()` at `backend/app/middleware/rate_limit.py:94`:
     ```python
     forwarded = request.headers.get("X-Forwarded-For")
     if forwarded:
         client_ip = forwarded.split(",")[0].strip()
     ```
- **Actual Security Impact:**
  1. In a production cluster running multiple Gunicorn/Uvicorn workers or multi-node Kubernetes pods, each worker maintains its own independent rate counter. An attacker can distribute brute-force attempts across workers, effectively multiplying the allowed request threshold by the worker count.
  2. By taking the leftmost IP from `X-Forwarded-For` without validating reverse proxy CIDRs, an attacker behind an unverified proxy could send arbitrary spoofed `X-Forwarded-For` headers to reset their rate limit bucket or frame other IP addresses. (Note: `IPParser.extract_client_ip` in `location_service.py` implements secure right-to-left traversal, but `rate_limit.py` does not use it).
- **Recommended Remediation:**
  1. Refactor `SlidingWindowRateLimiter` to support a Redis backend using Redis sliding-window sorted sets (`ZADD`, `ZREMRANGEBYSCORE`, `ZCARD`, `EXPIRE`).
  2. Refactor `RateLimitMiddleware` to call `IPParser.extract_client_ip(request)` so client IP extraction enforces configured trusted proxy boundaries.

---

### SEC-P3-005: Undocumented Phase 3 Environment Variables in `.env.example`
- **Severity:** LOW
- **Affected Component:** `backend/.env.example`
- **Evidence:**
  Inspection of `backend/.env.example` reveals that several critical Phase 3 configuration keys present in `backend/.env` are omitted from the example template:
  - `SENTINEL_GRANT_SECRET_CURRENT`
  - `SENTINEL_GRANT_SECRET_PREVIOUS`
  - `GEOIP_HTTP_URL`
  - `TRUSTED_PROXY_CIDRS`
  - `DISABLE_RATE_LIMIT`
- **Actual Security Impact:**
  DevOps engineers deploying SentinelAuth X into new environments using `.env.example` as a baseline may fail to configure dual-key rotation or trusted proxy CIDRs, leading to runtime failures or insecure fallback configurations.
- **Recommended Remediation:**
  Update `backend/.env.example` to document all Phase 3 environment variables with clear security commentary and minimum key length requirements.

---

### SEC-P3-006: Protocol Scope — OAuth 2.0 PKCE Implemented, Not OpenID Connect (OIDC)
- **Severity:** INFORMATIONAL
- **Affected Component:** `backend/app/services/oauth_service.py`, `backend/app/api/v1/oauth.py`
- **Evidence:**
  1. SentinelAuth X implements RFC 6749 (OAuth 2.0 Authorization Framework) and RFC 7636 (PKCE).
  2. OpenID Connect (OIDC) Core 1.0 features are not present:
     - No discovery endpoint at `/.well-known/openid-configuration`.
     - No public JSON Web Key Set endpoint (`/oauth/jwks`).
     - Token endpoint returns OAuth2 access tokens; it does not issue signed OpenID Connect ID Tokens (`id_token` JWT with `sub`, `aud`, `iss`, `auth_time`, `nonce`).
     - No `/oauth/userinfo` endpoint.
- **Actual Security Impact:**
  This is an architectural scoping observation, not a vulnerability. External applications integrating with SentinelAuth X must use standard OAuth 2.0 Authorization Code flow with PKCE, rather than standard OIDC libraries that mandate OIDC discovery documents and ID token validation.
- **Recommended Remediation:**
  Document explicitly in developer documentation that SentinelAuth X provides RFC 7636 OAuth 2.0 Authorization Server capabilities. If future requirements demand OIDC federation, add the discovery endpoint, JWKS distribution, and signed ID tokens.

---

## D. TEST RESULTS

All regression test suites and live database acceptance tests were executed. No tests were skipped.

### 1. Backend Regression Test Suite (Pytest)
- **Command:** `pytest backend/tests`
- **Execution Time:** 1.29 seconds
- **Summary:** **134 PASSED**, 0 failed, 0 errors, 0 skipped
- **Breakdown:**
  - `test_active_gatekeeper.py`: 18 passed (grant issuance, step-up, block, session binding, HMAC signature, replay)
  - `test_adversarial_isolation.py`: 9 passed (cross-tenant, role bypass, tenant context manipulation)
  - `test_alerts.py`: 9 passed (alert state transitions, severity filtering, tenant boundary)
  - `test_audit_trail.py`: 10 passed (append-only audit logs, export formats)
  - `test_device_service.py`: 5 passed (device fingerprinting, reputation)
  - `test_location_service.py`: 11 passed (GeoIP parsing, proxy traversal, private IP rejection)
  - `test_mfa_service.py`: 15 passed (TOTP generation/validation, recovery codes, account lockout)
  - `test_oauth_service.py`: 17 passed (PKCE S256, auth code lifecycle, client credentials, token exchange)
  - `test_persistence.py`: 7 passed (event and assessment persistence)
  - `test_policy_engine.py`: 15 passed (rule evaluation, risk threshold scoring)
  - `test_rate_limiter.py`: 8 passed (sliding window limit, retry-after header, IP extraction)
  - `test_risk_engine.py`: 10 passed (composite risk scoring, factor weighting)

### 2. Frontend Regression Test Suite (Vitest)
- **Command:** `npm run test`
- **Execution Time:** 1.98 seconds
- **Summary:** **30 PASSED**, 0 failed across 8 test suites
- **Breakdown:**
  - `src/features/auth/components/SignInForm.test.tsx`: 5 passed
  - `src/features/auth/components/AuthGuard.test.tsx`: 4 passed
  - `src/features/policies/components/PolicyList.test.tsx`: 4 passed
  - `src/features/activity/components/ActivityTable.test.tsx`: 4 passed
  - `src/features/alerts/components/AlertTimeline.test.tsx`: 4 passed
  - `src/features/dashboard/components/MetricsCards.test.tsx`: 3 passed
  - `src/features/analytics/components/RiskDistributionChart.test.tsx`: 3 passed
  - `src/services/api.test.ts`: 3 passed

### 3. Frontend Production Build Check (Vite)
- **Command:** `npm run build`
- **Execution Time:** 2.37 seconds
- **Output:** Clean build, 0 TypeScript errors, production bundle generated:
  - `dist/index.html`: 0.84 kB
  - `dist/assets/index-*.css`: 23.41 kB
  - `dist/assets/index-*.js`: 312.80 kB

### 4. Phase 3 Live Acceptance Test Suite (Supabase PostgreSQL)
- **Script:** `scripts/live_phase3_acceptance_test.py`
- **Database:** Supabase PostgreSQL 17.11 (`aws-0-ap-northeast-2.pooler.supabase.com:5432`)
- **Execution Time:** 26.24 seconds
- **Summary:** **6/6 SCENARIOS PASSED**
  - **Scenario 1:** OAuth App Registration & S256 PKCE Code Challenge Generation — *PASSED*
  - **Scenario 2:** Authorization Code Flow & S256 Code Exchange via API — *PASSED*
  - **Scenario 3:** Authorization Code Single-Use Consumption & Replay Prevention — *PASSED*
  - **Scenario 4:** Access Token Introspection & Signature/Expiry Validation — *PASSED*
  - **Scenario 5:** Dual-Key HMAC Grant Rotation (Current vs Previous Key) — *PASSED*
  - **Scenario 6:** Tenant-Isolated Protected App Activity & Audit Log CSV/JSON Export — *PASSED*

### 5. Phase 2.5 Live Acceptance Test Suite (Supabase PostgreSQL)
- **Script:** `scripts/live_acceptance_test.py`
- **Database:** Supabase PostgreSQL 17.11 (`aws-0-ap-northeast-2.pooler.supabase.com:5432`)
- **Execution Time:** 23.32 seconds
- **Summary:** **9/9 SCENARIOS PASSED**
  - **Scenario 1:** Baseline Low-Risk Login Approval & HMAC Grant Issuance — *PASSED*
  - **Scenario 2:** Medium-Risk Step-Up Challenge (RFC 6238 TOTP) & Replay Prevention — *PASSED*
  - **Scenario 3:** Critical-Risk Login (Tor Exit Node) Block Enforcement (HTTP 403) — *PASSED*
  - **Scenario 4:** Direct API Request Without Grant Rejection (HTTP 403) — *PASSED*
  - **Scenario 5:** Cryptographically Tampered Grant Rejection (HTTP 403) — *PASSED*
  - **Scenario 6:** Session Binding Protection (Refreshed Bearer Token Mismatch) — *PASSED*
  - **Scenario 7:** Cross-Tenant Isolation (Alpha Grant vs Beta Resource) — *PASSED*
  - **Scenario 8:** Cross-User Grant Theft Prevention (Bob using Alice's Grant) — *PASSED*
  - **Scenario 9:** Active Session Revocation Lifecycle (`/auth/session/revoke`) — *PASSED*

---

## E. PRODUCTION READINESS DECISION

### Decision: **CONDITIONALLY READY**

### Justification

SentinelAuth X has reached an advanced level of security engineering and architectural completeness:
1. **Active Gatekeeping:** The application has successfully transitioned from a passive risk telemetry logger to an active gatekeeper that halts unverified or blocked sessions with HTTP 403 Forbidden before protected endpoints can execute.
2. **Cryptographic Rigor:** The grant layer uses authenticated HMAC-SHA256 signatures, dual-key rotation windows, strict 300-second expiration, user and token binding, and active revocation.
3. **Standards-Compliant OAuth 2.0 PKCE:** Client applications and university portals integrate cleanly using RFC 7636 Authorization Code with S256 PKCE, featuring replay protection and strict redirect URI matching.
4. **Resilient Test Baseline:** 134 backend tests, 30 frontend tests, and 15 live database acceptance scenarios executed against live Supabase PostgreSQL with 100% pass rates.

However, the system is classified as **CONDITIONALLY READY** because two critical operational safeguards must be deployed before opening SentinelAuth X to public production traffic:

1. **Database Role Least Privilege (SEC-P3-001):** The runtime backend currently uses the Supabase superuser `postgres` role, which bypasses all PostgreSQL Row-Level Security policies. The unprivileged `sentinel_api` role is already created in the database, but production deployment must update `DATABASE_URL` to use `sentinel_api` and invoke `set_session_tenant_context` on connection acquisition.
2. **Distributed Rate Limiting (SEC-P3-004):** The rate limiter operates entirely in local process memory. In a multi-worker production deployment, rate limits will not synchronize across processes, allowing brute-force amplification. Rate limiting must be backed by a shared Redis instance.

Once these two items are addressed, SentinelAuth X will be fully **PRODUCTION READY**.
