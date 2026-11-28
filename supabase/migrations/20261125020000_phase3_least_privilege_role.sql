-- ============================================================================
-- SentinelAuth X — Phase 3 Database Least-Privilege Role & Tenant Context
-- Migration: 20261125020000_phase3_least_privilege_role.sql
-- Description:
--   1. Creates dedicated restricted application role `sentinel_api` with NOBYPASSRLS.
--   2. Grants minimal required CRUD permissions on `public` schema tables.
--   3. Introduces transactional tenant context functions (`set_tenant_context`, `clear_tenant_context`).
--   4. Preserves full administrative and migration capabilities for `postgres`.
-- ============================================================================

-- 1. Create dedicated application role (idempotent)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_api') THEN
        CREATE ROLE sentinel_api WITH 
            LOGIN 
            NOBYPASSRLS 
            NOSUPERUSER 
            NOCREATEDB 
            NOCREATEROLE 
            INHERIT;
        COMMENT ON ROLE sentinel_api IS 'Dedicated restricted application database role for SentinelAuth X API backend without BYPASSRLS privilege.';
    END IF;
END $$;

-- 2. Schema USAGE permissions
GRANT USAGE ON SCHEMA public TO sentinel_api;
GRANT USAGE ON SCHEMA auth TO sentinel_api;

-- 3. Table CRUD permissions
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO sentinel_api;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sentinel_api;

-- 4. Sequence permissions
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sentinel_api;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO sentinel_api;

-- 5. Read-only access to auth.users for foreign key validation and user existence checks
GRANT SELECT ON auth.users TO sentinel_api;

-- 6. Transaction-scoped Tenant Context Helpers
CREATE OR REPLACE FUNCTION public.set_tenant_context(p_user_id uuid, p_org_id uuid DEFAULT NULL)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, auth, pg_temp
AS $$
BEGIN
    -- Set request.jwt.claim.sub so auth.uid() resolves seamlessly in existing RLS policies
    PERFORM set_config('request.jwt.claim.sub', p_user_id::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
    IF p_org_id IS NOT NULL THEN
        PERFORM set_config('app.current_organization_id', p_org_id::text, true);
    END IF;
END;
$$;

COMMENT ON FUNCTION public.set_tenant_context(uuid, uuid) IS 
'Sets transaction-local tenant context for RLS evaluation (is_local=true guarantees auto-clear on commit/rollback).';

CREATE OR REPLACE FUNCTION public.clear_tenant_context()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, auth, pg_temp
AS $$
BEGIN
    PERFORM set_config('request.jwt.claim.sub', '', true);
    PERFORM set_config('request.jwt.claim.role', '', true);
    PERFORM set_config('app.current_organization_id', '', true);
END;
$$;

COMMENT ON FUNCTION public.clear_tenant_context() IS 
'Explicitly clears transaction-local tenant context for connection pooling hygiene.';

-- 7. Grant execution on context functions
GRANT EXECUTE ON FUNCTION public.set_tenant_context(uuid, uuid) TO sentinel_api, authenticated;
GRANT EXECUTE ON FUNCTION public.clear_tenant_context() TO sentinel_api, authenticated;
