# SentinelAuth X — Supabase Infrastructure & Security Remediation

## Overview
This directory contains database migrations, security remediation scripts, and verification queries for the SentinelAuth X Supabase project (`hoptfiesjrpujeizmwdw`).

## Architecture & Boundary
- **Auth Provider**: Managed Supabase GoTrue Auth (email/password, session tokens, password recovery).
- **Client Access**: The frontend communicates with Supabase Auth strictly via `@supabase/supabase-js` using publishable anon keys.
- **Data Boundary**: Application telemetry, login risk evaluation, policy configuration, and audit metrics are handled by the FastAPI service (`http://127.0.0.1:8000`). No direct table access is performed from client code.
- **Zero Secret Leakage**: No service-role keys or database credentials exist in frontend code.

## Security Remediation: `public.rls_auto_enable()`
PostgreSQL event-trigger functions defined with `SECURITY DEFINER` must not grant `EXECUTE` to `PUBLIC`, `anon`, `authenticated`, or `service_role`. Granting `EXECUTE` on functions in the `public` schema exposes them to remote RPC invocation via PostgREST.

### Migration Files
1. [`migrations/20261027000000_remediate_rls_auto_enable_permissions.sql`](migrations/20261027000000_remediate_rls_auto_enable_permissions.sql):
   - Revokes `EXECUTE` on `public.rls_auto_enable()` from `PUBLIC`, `anon`, `authenticated`, and `service_role`.
   - Preserves function ownership (`postgres` / `supabase_admin`) and the enabled `ensure_rls` DDL event trigger.
2. [`migrations/verify_remediation.sql`](migrations/verify_remediation.sql):
   - Checks effective privileges with `has_function_privilege`.
   - Inspects `pg_event_trigger` for trigger status (`evtenabled = 'O'`).
   - Executes a transactional probe table test (`CREATE TABLE` -> verify `relrowsecurity` -> `ROLLBACK`) leaving zero database residue.

### Manual Execution Instructions
In the [Supabase Dashboard SQL Editor](https://supabase.com/dashboard/project/hoptfiesjrpujeizmwdw/sql):
1. Paste and run `20261027000000_remediate_rls_auto_enable_permissions.sql`.
2. Paste and run `verify_remediation.sql`.
3. Confirm all verification checks return nominal outputs.
