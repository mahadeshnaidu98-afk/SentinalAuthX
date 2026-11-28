# SENTINELAUTH X — PHASE 3 ARCHITECTURE & IMPLEMENTATION PLAN
## Production Hardening, Real-World Integration & Deployment Readiness

**Author:** Principal Security Architect & DevSecOps Engineer  
**Date:** 2026-11-25T18:35:00+05:30  
**Baseline Test Status:** 117 Backend Tests Passing | 30 Frontend Tests Passing | 9 Live Acceptance Scenarios Passing

---

## 1. Architectural Objectives & Threat Model

Phase 3 transitions SentinelAuth X from an active gatekeeper into a production-hardened, multi-application Zero-Trust Authentication Platform.

### Core Objectives:
1. **Database Least-Privilege Role (`sentinel_api`):** Remove direct reliance on `postgres` (`BYPASSRLS`), establishing transactional tenant context isolation.
2. **Real GeoIP & Threat Intelligence:** Replace synthetic heuristics with production GeoIP resolution (MaxMind / HTTP provider), trusted reverse proxy parsing (RFC 7239), and Tor exit-node / VPN threat feeds.
3. **External Application Integration:** Deliver a standard-compliant OAuth 2.0 / PKCE authorization code protocol, application registry, and a working sample protected employee portal.
4. **Authentication & Session Hardening:** Implement dual-key HMAC rotation, grant versioning, emergency MFA recovery codes, and brute-force account lockouts.
5. **API Security & Abuse Prevention:** Implement distributed sliding-window rate limiting, hardened HTTP security headers, and request sanitization.
6. **Incident Response & Monitoring:** Add full alert triage workflows (assign, investigate, resolve), audit timeline correlation, and CSV/JSON export.
7. **Observability & Deployment:** Structured JSON logging with correlation IDs, latency tracking, Docker multi-stage builds, and production ASGI configuration.

---

## 2. Module Execution Roadmap

```mermaid
flowchart TD
    M0["Baseline Verification (117 Backend, 30 Frontend)"] --> MA["Module A: DB Least-Privilege & Tenant Context"]
    MA --> MB["Module B: Real GeoIP, Proxy Parsing & Threat Feeds"]
    MB --> MC["Module C: External App Integration & Sample Portal"]
    MC --> MD["Module D: Auth Hardening, Key Rotation & Recovery Codes"]
    MD --> ME["Module E: Distributed Rate Limiting & Security Headers"]
    ME --> MF["Module F & H: Alerts Workflow, Timeline & Structured Logging"]
    MF --> MG["Module G & I: Production Containerization & Technical Docs"]
    MG --> MJ["Module J: Full Regression & Security Verification"]
```

### Module A — Database Least-Privilege Security
- Create `sentinel_api` role with `NOBYPASSRLS`, `NOSUPERUSER`, `NOCREATEDB`.
- Grant scoped `SELECT, INSERT, UPDATE, DELETE` on `public` tables.
- Establish transaction-scoped context: `SET LOCAL app.current_organization_id = '<org_id>';` and `SET LOCAL app.current_user_id = '<user_id>';`.
- Automatic reset on connection pool checkin (`RESET ALL`).

### Module B — Real GeoIP & Reputation Intelligence
- Trusted proxy validator: Parses `X-Forwarded-For` and `Forwarded` only from configurable trusted upstream proxies.
- IP Classifier: Detects IPv4, IPv6, RFC 1918 private, loopback, and link-local ranges.
- Real GeoIP Resolver: Pluggable engine supporting local MaxMind GeoLite2 databases or HTTP GeoIP APIs, with graceful offline handling.
- Tor Exit Node & VPN Feeds: Dynamic cached in-memory and file-backed cache of known Tor exit nodes and anonymizer prefixes.

### Module C — External Protected Application Integration
- Table `public.protected_apps`: Application registry with client ID, hashed secret, redirect URIs, and tenant association.
- OAuth 2.0 with PKCE (RFC 7636):
  - `GET /api/v1/oauth/authorize`: Initiates authorization flow, strictly validates `redirect_uri` and PKCE `code_challenge`.
  - `POST /api/v1/oauth/token`: Exchanges single-use authorization code + `code_verifier` for application-scoped token and grant.
- External Application Middleware & Sample Portal:
  - Working sample portal in `examples/sample_portal/` demonstrating normal login, MFA challenge, and blocked access.

### Module D & E — Authentication Hardening & API Abuse Prevention
- Key Rotation: Dual-key HMAC verification (`SENTINEL_GRANT_SECRET_CURRENT`, `SENTINEL_GRANT_SECRET_PREVIOUS`).
- Emergency MFA Recovery Codes: 10 single-use cryptographically random recovery codes hashed in database.
- Sliding Window Rate Limiting: Redis-compatible interface with clean in-memory fallback.
- Security Headers Middleware: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy.

### Module F & H — Security Monitoring & Structured Observability
- Alert Investigation: Status (`new`, `investigating`, `resolved`, `dismissed`), analyst assignment, and notes.
- Security Timeline: Chronological audit trail per organization and user.
- Structured JSON Logger: Contextual logging with request correlation IDs and strict redaction of tokens and secrets.

### Module G, I & J — Deployment Readiness & Full Acceptance Testing
- Multi-stage Dockerfile and Docker Compose stack.
- Comprehensive technical documentation and integration guides.
- Execution of all regression suites ensuring 100% pass rate.
