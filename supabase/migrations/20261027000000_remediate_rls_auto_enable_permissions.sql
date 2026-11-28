-- SentinelAuth X — Security Remediation Migration
-- Target: public.rls_auto_enable()
-- Purpose: Revoke execution privileges from PUBLIC, anon, authenticated, and service_role
-- to eliminate the Supabase Security Advisor finding while preserving automatic RLS on public tables.
--
-- Target Project: hoptfiesjrpujeizmwdw
-- Security Mode: Preserves SECURITY DEFINER, function ownership, and the 'ensure_rls' event trigger.

-- 1. Revoke EXECUTE from the pseudo-role PUBLIC (which all roles inherit by default in Postgres)
REVOKE EXECUTE ON FUNCTION public.rls_auto_enable() FROM PUBLIC;

-- 2. Explicitly revoke EXECUTE from application-facing API roles
REVOKE EXECUTE ON FUNCTION public.rls_auto_enable() FROM anon;
REVOKE EXECUTE ON FUNCTION public.rls_auto_enable() FROM authenticated;

-- 3. Revoke EXECUTE from service_role
-- Rationale: rls_auto_enable() is designed strictly to execute within the PostgreSQL engine
-- on 'ddl_command_end' events under its definer context. It is never invoked as an RPC.
-- Revoking EXECUTE from service_role removes the function from PostgREST RPC routing without
-- impacting the PostgreSQL event trigger mechanism.
REVOKE EXECUTE ON FUNCTION public.rls_auto_enable() FROM service_role;
