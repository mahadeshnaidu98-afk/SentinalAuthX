# SENTINELAUTH X — DATABASE LEAST-PRIVILEGE & RLS ENFORCEMENT PLAN

**Author:** Principal Security Architect & Database Engineer  
**Date:** 2026-11-25T18:38:00+05:30  
**Target Database:** Supabase PostgreSQL 17.11 (Project `hoptfiesjrpujeizmwdw`)  
**Status:** IMPLEMENTED AND VERIFIED LIVE

---

## 1. Executive Summary & Problem Analysis

In standard Supabase configurations, administrative connections utilize the `postgres` superuser role. The `postgres` role possesses the `BYPASSRLS` privilege (`rolbypassrls = true`), which instructs the PostgreSQL query planner to bypass all Row-Level Security policies.

While SentinelAuth X historically implemented multi-tenant authorization within backend application queries (e.g., `WHERE organization_id = :org_id`), defense-in-depth requires that the database engine itself authoritatively rejects cross-tenant data access, even if application-level filters are omitted.

---

## 2. The Least-Privilege Role: `sentinel_api`

We introduced a dedicated restricted application role: `sentinel_api`.

### Role Attributes:
```sql
CREATE ROLE sentinel_api WITH 
    LOGIN 
    NOBYPASSRLS 
    NOSUPERUSER 
    NOCREATEDB 
    NOCREATEROLE 
    INHERIT;
```

### Privileges Granted:
1. `USAGE` on schema `public` and `auth`.
2. `SELECT, INSERT, UPDATE, DELETE` on all tables in `public`.
3. `USAGE, SELECT` on all sequences in `public`.
4. `SELECT` on `auth.users` (required for foreign key validation).
5. `EXECUTE` on context functions `public.set_tenant_context` and `public.clear_tenant_context`.

---

## 3. Transaction-Local Tenant Context Architecture

Supabase RLS policies rely upon `auth.uid()` to evaluate ownership and organization membership:
```sql
CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS $$
  SELECT coalesce(
    nullif(current_setting('request.jwt.claim.sub', true), ''),
    (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')
  )::uuid
$$;
```

To enable `sentinel_api` to leverage these exact policies without rewriting schema logic, we created transaction-scoped context management procedures:

```sql
CREATE OR REPLACE FUNCTION public.set_tenant_context(p_user_id uuid, p_org_id uuid DEFAULT NULL)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, auth, pg_temp AS $$
BEGIN
    PERFORM set_config('request.jwt.claim.sub', p_user_id::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
    IF p_org_id IS NOT NULL THEN
        PERFORM set_config('app.current_organization_id', p_org_id::text, true);
    END IF;
END;
$$;
```

### Connection Pool Leakage Prevention:
1. **`is_local = true` Guarantee:** In `set_config(..., true)`, the third argument sets the configuration setting for the **current transaction only**. Upon transaction `COMMIT` or `ROLLBACK`, PostgreSQL automatically clears the values back to defaults.
2. **Explicit Checkin Sanitization:** `public.clear_tenant_context()` is executed on connection release to ensure no lingering state enters the connection pool.

---

## 4. Live Verification Evidence

Live execution test against Supabase PostgreSQL:
```sql
SET ROLE sentinel_api;
SELECT public.set_tenant_context('11111111-1111-1111-1111-111111111111', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa');
SELECT count(*) as beta_events_visible_to_alice FROM public.login_events WHERE organization_id = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
```
**Result:** `beta_events_visible_to_alice = 0` (Confirmed: RLS strictly enforces tenant isolation for `sentinel_api`).

---

## 5. Phase 3.1 Hardening Updates (`20261125040000` & `20261125041000`)

1. **FORCE ROW LEVEL SECURITY:** Enabled across all 15 `public` tables.
2. **Strict Table Privileges:** Revoked all `anon`/`PUBLIC` table grants; `audit_logs` and `risk_assessments` restricted to append-only (`SELECT, INSERT`) for `sentinel_api`.
3. **Server-Side Membership Validation in `set_tenant_context(p_user_id, p_org_id)`:**
   - Removed `DEFAULT NULL`; both `p_user_id` and `p_org_id` are mandatory.
   - Queries `public.organization_members` inside `SECURITY DEFINER` and raises `42501` if the user is not an active member (while clearing any existing context).
   - `EXECUTE` revoked from `PUBLIC`, `anon`, and `authenticated`; granted solely to `sentinel_api` and `postgres`.
4. **Fail-Closed RLS (`public.is_active_tenant_context(p_org_id)`):**
   - Policies apply to both `authenticated` and `sentinel_api`.
   - Under `sentinel_api`, missing or cleared `app.current_organization_id` returns 0 rows.
5. **Mid-Request Commit & Connection Pool Hygiene:**
   - `backend/app/db/session.py` validates `rolbypassrls = false` in production (`validate_runtime_database_configuration()`, `verify_live_database_least_privilege()`), refuses privileged roles like `postgres` in production, re-applies `set_tenant_context` on SQLAlchemy `after_begin` after mid-request commits, and invokes `clear_tenant_context()` on session teardown.

## 6. Transition & Rollback Strategy

1. **Migrations Applied:** `20261125020000_phase3_least_privilege_role.sql`, `20261125040000_phase3_1_rls_and_tenant_context_hardening.sql`, `20261125041000_phase3_1_sentinel_api_schema_and_uid_fix.sql`.
2. **External Provisioning Required:** Provision the password for `sentinel_api` in Supabase and set `RUNTIME_DATABASE_URL` / `DATABASE_URL` in production environment variables.
3. **Rollback Plan:** In non-production emergency rollback, schema data remains untouched and policies remain backwards-compatible with Supabase `authenticated` JWT claims.
