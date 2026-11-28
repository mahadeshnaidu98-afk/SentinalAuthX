-- SentinelAuth X — Safe Verification Queries for rls_auto_enable() Remediation
-- Target Project: hoptfiesjrpujeizmwdw
-- Run this script in the Supabase SQL Editor after applying the remediation migration.

-- 1. Inspect function definition, owner, security mode, search_path, and ACL
SELECT 
    p.proname AS function_name,
    n.nspname AS schema_name,
    pg_get_userbyid(p.proowner) AS function_owner,
    p.prosecdef AS is_security_definer,
    p.proconfig AS search_path_config,
    p.proacl AS access_control_list
FROM pg_proc p
JOIN pg_namespace n ON p.pronamespace = n.oid
WHERE n.nspname = 'public' AND p.proname = 'rls_auto_enable';
-- Expected:
-- is_security_definer: true
-- function_owner: postgres or supabase_admin

-- 2. Inspect event trigger status and target procedure
SELECT 
    evtname AS trigger_name,
    evtenabled AS status_code,
    CASE evtenabled
        WHEN 'O' THEN 'ENABLED (Origin & Local)'
        WHEN 'D' THEN 'DISABLED'
        WHEN 'A' THEN 'ALWAYS'
        WHEN 'R' THEN 'REPLICA'
        ELSE 'UNKNOWN'
    END AS status_description,
    evtevent AS event_type,
    evtowner::regrole AS trigger_owner,
    evtfoid::regprocedure AS function_invoked
FROM pg_event_trigger
WHERE evtname = 'ensure_rls';
-- Expected:
-- status_code: 'O'
-- status_description: 'ENABLED (Origin & Local)'
-- event_type: 'ddl_command_end'
-- function_invoked: 'public.rls_auto_enable()'

-- 3. Verify effective function execution privileges across all roles
SELECT 
    has_function_privilege('public', 'public.rls_auto_enable()', 'EXECUTE') AS public_can_execute,
    has_function_privilege('anon', 'public.rls_auto_enable()', 'EXECUTE') AS anon_can_execute,
    has_function_privilege('authenticated', 'public.rls_auto_enable()', 'EXECUTE') AS authenticated_can_execute,
    has_function_privilege('service_role', 'public.rls_auto_enable()', 'EXECUTE') AS service_role_can_execute,
    has_function_privilege(pg_get_userbyid(p.proowner), 'public.rls_auto_enable()', 'EXECUTE') AS owner_can_execute
FROM pg_proc p
JOIN pg_namespace n ON p.pronamespace = n.oid
WHERE n.nspname = 'public' AND p.proname = 'rls_auto_enable';
-- Expected output:
-- public_can_execute: false
-- anon_can_execute: false
-- authenticated_can_execute: false
-- service_role_can_execute: false
-- owner_can_execute: true

-- 4. Functional Probe: Verify automatic RLS enablement on newly created tables
-- Executed inside a transaction with rollback to leave zero persistent database artifacts
BEGIN;

CREATE TABLE public.__test_rls_probe (id int);

SELECT 
    relname AS test_table_name,
    relrowsecurity AS rls_automatically_enabled,
    CASE 
        WHEN relrowsecurity THEN 'PASS: RLS automatically enabled by ensure_rls event trigger'
        ELSE 'FAIL: RLS was not automatically enabled'
    END AS verification_result
FROM pg_class
WHERE relname = '__test_rls_probe' AND relnamespace = 'public'::regnamespace;
-- Expected output:
-- rls_automatically_enabled: true
-- verification_result: 'PASS: RLS automatically enabled by ensure_rls event trigger'

ROLLBACK;
