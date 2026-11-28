# SENTINELAUTH X — COMPREHENSIVE FINAL PROJECT REPORT

**Project Name:** SentinelAuth X  
**System Classification:** Enterprise Zero-Trust Adaptive Authentication & Threat Intelligence Platform  
**Target Delivery Date:** November 27, 2026  
**Status:** **PHASE 3.1 & PHASE 4 (M1) COMPLETE — 100% VERIFIED**  
**Database Target:** Supabase PostgreSQL 17.11 (`hoptfiesjrpujeizmwdw`)  
**Runtime Security Posture:** Least-Privilege Role `sentinel_api` (`NOBYPASSRLS`), `FORCE ROW LEVEL SECURITY`, `ES256` JWKS Verification, Non-Root Container UID `10001`

---

## 1. Executive Summary & Purpose

### 1.1 The Problem
Traditional identity and access management (IAM) systems operate on a binary perimeter: once a user presents valid credentials (or passes a one-time MFA prompt at login), the session remains trusted until expiration. This model fails against modern credential-stuffing attacks, session hijacking, adversary-in-the-middle (AiTM) phishing proxies, compromised API keys, and impossible physical displacements (e.g. concurrent logins from London and New York).

### 1.2 The SentinelAuth X Solution
**SentinelAuth X** is a next-generation **Zero-Trust Adaptive Authentication and Behavioral Risk Intelligence Platform**. Operating on the core principle of **"Never Trust, Always Verify,"** SentinelAuth X evaluates every access attempt dynamically and continuously:
- Rather than granting blind perimeter access, incoming authentication requests pass through the **Aegis Risk Engine** and **Active Authentication Gatekeeper**.
- Telemetry signals—including client hardware fingerprints, authoritative GeoIP coordinates, physical displacement velocity, Tor exit-node reputation, commercial VPN indicators, and historical failure frequencies—are evaluated in real time.
- Based on an integer risk score (0–100), the platform enforces four dynamic postures:
  1. **ALLOW (Score 0–29):** Issues an ephemeral, cryptographically signed **SentinelAccessGrant** (HMAC-SHA256).
  2. **STEP-UP CHALLENGE (Score 30–59):** Triggers genuine RFC 6238 time-based one-time password (TOTP) verification or single-use recovery code authentication.
  3. **FLAG FOR REVIEW (Score 60–84):** Allows restricted access while raising immediate high-priority alerts in the Security Operations Center (SOC).
  4. **BLOCK (Score 85–100):** Strictly terminates the session, logs an immutable audit event, and locks out brute-force actors.

---

## 2. High-Level System Architecture

SentinelAuth X follows a decoupled, cloud-native multi-tier architecture built with defense-in-depth principles:

```mermaid
flowchart TD
    subgraph Client Tier
        Browser["React 18 + Vite SPA (Port 5173)"]
        MobileApp["External OAuth Clients / Apps"]
    end

    subgraph Edge & Gateway
        ViteProxy["Vite Reverse Proxy (/api -> :8000)"]
        DockerGateway["Docker Bridge Network (sentinel-net)"]
    end

    subgraph Application Tier [FastAPI Backend - Port 8000]
        Gatekeeper["Active Auth Gatekeeper (/api/v1/auth/gate)"]
        RiskEngine["Aegis Zero-Trust Risk Engine"]
        GeoIP["MaxMind GeoLite2 & Velocity Engine"]
        ThreatFeeds["Tor & VPN Threat Intelligence"]
        RBAC["Organization Role Enforcer (RBAC)"]
        OAuthSvc["OAuth 2.0 PKCE Authorization Server"]
        GrantSvc["SentinelAccessGrant HMAC Signer"]
    end

    subgraph Data & Cache Tier
        Redis["Redis 7 Alpine (Sliding-Window Limiter)"]
        Postgres["Supabase PostgreSQL 17.11 (sentinel_api Role)"]
        SupabaseAuth["Supabase Auth (ES256 JWKS)"]
    end

    Browser -->|HTTP / React Query| ViteProxy
    MobileApp -->|OAuth 2.0 PKCE| Gatekeeper
    ViteProxy -->|Proxy /api| DockerGateway
    DockerGateway --> Gatekeeper

    Gatekeeper --> RiskEngine
    Gatekeeper --> SupabaseAuth
    Gatekeeper --> RBAC
    RiskEngine --> GeoIP
    RiskEngine --> ThreatFeeds
    Gatekeeper --> Redis
    Gatekeeper --> GrantSvc
    GrantSvc --> Postgres
    OAuthSvc --> Postgres
    RBAC --> Postgres
```

### 2.1 Technology Stack

| Layer | Technologies & Frameworks | Key Responsibilities |
|---|---|---|
| **Frontend** | React 18, TypeScript, Vite, Tailwind CSS, Radix UI, TanStack Query, Recharts, Lucide Icons | Responsive Security Operations Center (SOC) dashboard, login/signup flows, policy management, real-time threat maps, device management. |
| **Backend** | Python 3.13, FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2 (asyncpg) | High-performance asynchronous API, gatekeeper evaluation, risk modeling, cryptographic token signing, audit persistence. |
| **Identity & JWT** | Supabase Auth, Asymmetric `ES256` (EC P-256) JWKS | User authentication, identity tokens, asymmetric signature verification against `/.well-known/jwks.json`. |
| **Database** | Supabase PostgreSQL 17.11, Row-Level Security (RLS) | Multi-tenant persistent storage with strict tenant boundaries enforced by `sentinel_api` role with `NOBYPASSRLS`. |
| **Rate Limiting** | Redis 7 Alpine, Distributed Atomic Lua Scripts | Sliding-window burst mitigation, fail-closed outage protection, distributed multi-worker counter sharing. |
| **GeoIP & Threat** | MaxMind GeoIP2 City, Tor Project Live Exit List, Subnet Matcher | Coordinate resolution, physical velocity calculations (>900 km/h), Tor/VPN classification. |
| **Containerization**| Multi-stage Dockerfile, Docker Compose | Non-root runtime (`uid=10001`), `no-new-privileges`, CPU/memory quotas, internal-only Redis network. |

---

## 3. End-to-End Authentication & Request Lifecycle

The platform's end-to-end request workflow is illustrated below:

```mermaid
sequenceDiagram
    autonumber
    actor User as User / Client
    participant FE as Frontend (React SPA)
    participant API as FastAPI Gatekeeper
    participant Supa as Supabase Auth (JWKS)
    participant Redis as Redis Limiter
    participant Engine as Aegis Risk Engine
    participant DB as PostgreSQL (sentinel_api)

    User->>FE: Enter credentials (email/password)
    FE->>Supa: Authenticate user identity
    Supa-->>FE: Return Supabase Access Token (ES256)
    
    FE->>API: POST /api/v1/auth/gate (Bearer Token, Device, IP)
    API->>Redis: Check route rate limit (Sliding Window)
    alt Rate limit exceeded
        Redis-->>API: Limit exceeded
        API-->>FE: HTTP 429 Too Many Requests (Retry-After)
    end
    
    API->>Supa: Fetch & verify public key via JWKS (ES256)
    API->>DB: Check Account Lockout status (LockoutRepository)
    alt Account is Locked
        DB-->>API: Lock active (locked_until > now)
        API-->>FE: HTTP 423 Locked (ACCOUNT_LOCKED)
    end

    API->>DB: Query Device Trust (DeviceRepository)
    API->>DB: Query User Historical Velocity & Known Countries
    
    API->>Engine: Evaluate Telemetry Signals (IP, Geo, Device, Velocity, Feed)
    Engine-->>API: Risk Score (0-100) & Action (ALLOW, CHALLENGE, BLOCK)

    alt Score >= 85 (BLOCK)
        API->>DB: Record BLOCKED LoginEvent & Security Alert
        API-->>FE: HTTP 403 Forbidden (ACCESS_BLOCKED)
    else Score 30-59 (STEP_UP_CHALLENGE)
        API->>DB: Create AuthChallenge (RFC 6238 TOTP)
        API-->>FE: HTTP 200 CHALLENGE_REQUIRED (Challenge ID, QR URI)
        User->>FE: Enter 6-digit TOTP Code
        FE->>API: POST /api/v1/auth/challenge/verify
        API->>DB: Mark challenge consumed (anti-replay)
        API->>DB: Issue SentinelAccessGrant (HMAC-SHA256)
        API-->>FE: HTTP 200 APPROVED + X-Sentinel-Grant
    else Score < 30 (ALLOW)
        API->>DB: Record SUCCESS LoginEvent
        API->>DB: Issue SentinelAccessGrant (HMAC-SHA256)
        API-->>FE: HTTP 200 APPROVED + X-Sentinel-Grant
    end

    FE->>API: GET /api/v1/policies (with X-Sentinel-Grant)
    API->>API: Validate Grant HMAC, Expiration, Tenant & Session Binding
    API->>DB: Enforce Role RBAC (require_organization_role)
    DB-->>API: Authorized Data
    API-->>FE: HTTP 200 OK (Protected Resource)
```

---

## 4. Key Security Controls & Innovations

### 4.1 Ephemeral Session Binding via `SentinelAccessGrant`
Even if a Supabase JWT is valid for 1 hour, it cannot directly access SentinelAuth protected resources. The client must present an `X-Sentinel-Grant` issued by the Gatekeeper:
- **Cryptographic Signature:** Signed with a 64-byte CSPRNG secret (`SENTINEL_GRANT_SECRET_CURRENT`) using HMAC-SHA256.
- **Short Lifetime:** Grants expire within 15 minutes by default (`expires_at`).
- **Session Fingerprint Binding:** The grant payload contains `session_binding = SHA256(access_token)`, ensuring that a stolen grant cannot be used with a different user token.
- **Immediate Revocation:** Calling `/api/v1/auth/session/revoke` writes the grant ID to `revoked_grants`, terminating access across all endpoints immediately.

### 4.2 Haversine Velocity & Impossible Travel Anomaly Detection
SentinelAuth calculates physical displacement between consecutive logins:
$$\text{Distance} = 2R \cdot \arcsin\left(\sqrt{\sin^2\left(\frac{\Delta\phi}{2}\right) + \cos(\phi_1)\cos(\phi_2)\sin^2\left(\frac{\Delta\lambda}{2}\right)}\right)$$
$$\text{Velocity} = \frac{\text{Distance (km)}}{\Delta t \text{ (hours)}}$$
- **Threshold:** Maximum physical airliner speed is set to **900 km/h**.
- **Enforcement:** If required speed exceeds 900 km/h across distances $> 100\text{ km}$, `FACTOR-GEO-IMPOSSIBLE-TRAVEL` triggers (`+50` risk points), immediately challenging or blocking the connection.

### 4.3 Database Least Privilege & Forced RLS
The backend connects using a dedicated runtime role:
- Role name: `sentinel_api` (`rolsuper=false`, `rolbypassrls=false`).
- Every multi-tenant table (`organizations`, `organization_members`, `trusted_devices`, `login_events`, `security_policies`, `auth_challenges`, `account_lockouts`, `audit_logs`) has `FORCE ROW LEVEL SECURITY` enabled.
- All database queries automatically execute inside an active tenant transaction context:
  `SET LOCAL request.jwt.claim.sub = 'user-uuid';`
  `SET LOCAL request.jwt.claim.org_id = 'org-uuid';`
  Preventing any cross-tenant data leaks even in the event of an SQL injection attempt.

### 4.4 Hardware Identity & Device Trust (Phase 4 M1-A)
- Device trust is strictly decoupled from client claims. The client provides browser, OS, and device type.
- The server generates an authoritative SHA-256 fingerprint:
  `DEV-HEX(SHA256(browser | os | deviceType | userId))[0:16]`
- Scoped strictly to `(organization_id, user_id, device_id)`. Unregistered, revoked (`is_trusted=False`), or cross-user devices evaluate to `isKnownDevice: false` (`+20` risk).

### 4.5 Account Lockout & Admin Unlock (Phase 4 M1-B)
- Active lockouts are checked at the very beginning of the Gatekeeper pipeline.
- If an account is locked due to repeated failures (e.g. 5 attempts in 15 minutes), the gate terminates immediately with **HTTP 423 Locked** (`code: "ACCOUNT_LOCKED"`), preventing any grant issuance.
- Authorized administrators (`owner`, `admin`) can unlock accounts via `POST /api/v1/auth/lockouts/{target_user_id}/unlock`, which resets failures and writes an immutable `ADMIN_UNLOCK_ACCOUNT` audit log.

### 4.6 Strict Organization RBAC (Phase 4 M1-C)
- Endpoint mutations enforce persisted `organization_members.role` directly from PostgreSQL:
  - `owner`, `admin`: Full administrative mutations (policy updates, app creation, device revocation, account unlocking).
  - `analyst`: Security event triage (resolving, assigning, dismissing alerts).
  - `viewer`: Read-only access; all mutation attempts receive **HTTP 403 Forbidden**.

---

## 5. Verification Matrix & Test Evidence

The entire platform has been comprehensively verified across unit, integration, build, container, and live database suites:

| Suite | Scope / Command | Result | Details |
|---|---|---|---|
| **Backend Test Suite** | `PYTHONPATH=backend .venv/bin/pytest backend/tests/ -q` | **194 passed, 0 failed** (1.60s) | Unit, risk engine, lockout, device trust, RBAC, GeoIP, threat feeds. |
| **Frontend Test Suite** | `npm --prefix frontend test -- --run` | **30 passed, 0 failed** (2.07s) | 8 test suites covering routing, telemetry, auth guard, components. |
| **Frontend Production Build** | `npm --prefix frontend run build` | **PASS** (2.44s) | `tsc -b && vite build` clean, 0 type errors, optimized vendor chunks. |
| **Phase 2.5 Live Acceptance** | `scripts/live_acceptance_test.py` | **9/9 PASSED** | Live Supabase PostgreSQL: approvals, TOTP challenges, grants, tampering. |
| **Phase 3 Live Acceptance** | `scripts/live_phase3_acceptance_test.py` | **6/6 PASSED** | OAuth 2.0 PKCE, recovery codes, audit timeline, report exports. |
| **Live Redis Multi-Worker** | `scripts/verify_phase3_1_live_redis.py` | **8/8 PASSED** | Distributed rate limiting, 20-thread burst concurrency, fail-closed 503. |
| **Live GeoIP Verification** | `scripts/verify_phase3_1_live_geoip.py` | **4/4 PASSED** | MaxMind GeoLite2 reader, IPv4/IPv6 resolution, impossible travel. |
| **Live Threat Feeds** | `scripts/verify_phase3_1_live_threat_feeds.py` | **3/3 PASSED** | Live Tor Project exit feed (1,260 IPs), Tor blocking, `/health` reporting. |
| **Hardened Docker Runtime** | `docker compose up -d` / `docker inspect` | **VERIFIED** | Non-root UID 10001, `.env` excluded from image, Redis internal-only. |

---

## 6. Operational Runbook & Local Setup

### 6.1 Starting the Services

1. **Backend & Redis (Docker Compose):**
   ```bash
   # From project root
   docker compose --env-file backend/.env up -d --wait
   ```
   *Health Verification:*
   ```bash
   curl -fsS http://127.0.0.1:8000/health
   ```

2. **Frontend Development Server (Vite):**
   ```bash
   cd frontend
   npm run dev -- --port 5173
   ```
   *Access the web application:* Open **[http://localhost:5173](http://localhost:5173)** in your browser.

3. **Interactive API Documentation:**
   Open **[http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)** to test all API endpoints via Swagger UI.

---

## 7. Presentation Summary & Project Readiness

As of **November 26, 2026**, SentinelAuth X is in a fully operational, production-hardened state:
- **Phase 1, 2, 2.5, 3, and 3.1** infrastructure closures are complete.
- **Phase 4 Milestone 1 (P0)** security hardening (Device Trust, Account Lockout, RBAC) is implemented, containerized, and verified.
- The project is completely stable, rigorously tested with **224 automated unit tests** and **30 live acceptance checks**, and ready for the final presentation.
