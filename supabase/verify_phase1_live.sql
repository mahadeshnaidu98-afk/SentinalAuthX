-- ============================================================================
-- SentinelAuth X — Phase 1 Live Database Read-Only Verification Script
-- File: supabase/verify_phase1_live.sql
-- Target Project: hoptfiesjrpujeizmwdw (PostgreSQL 17.11)
--
-- PURPOSE:
--   Comprehensive, strictly READ-ONLY audit script to verify live database state
--   after executing consolidated_phase1_migration.sql.
--   Does NOT insert, update, delete, or alter any database objects.
--
-- USAGE:
--   1. Open the Supabase Dashboard: https://supabase.com/dashboard/project/hoptfiesjrpujeizmwdw/sql
--   2. Paste and run this script in the SQL Editor.
--   3. Review the diagnostic query results across all 8 verification sections.
-- ============================================================================

-- ----------------------------------------------------------------------------
-- SECTION 1: Table Existence & OID Verification (8 Required Tables)
-- ----------------------------------------------------------------------------
SELECT 
    t.table_name,
    t.table_type,
    c.oid AS table_oid,
    pg_size_pretty(pg_total_relation_size(c.oid)) AS total_size,
    CASE 
        WHEN t.table_name IN (
            'profiles', 'organizations', 'organization_members', 'protected_apps',
            'login_events', 'risk_assessments', 'security_policies', 'audit_logs'
        ) THEN 'PASS: Expected Core Table'
        ELSE 'INFO: Additional Table'
    END AS audit_status
FROM information_schema.tables t
JOIN pg_class c ON c.relname = t.table_name
JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = t.table_schema
WHERE t.table_schema = 'public'
  AND t.table_name IN (
    'profiles',
    'organizations',
    'organization_members',
    'protected_apps',
    'login_events',
    'risk_assessments',
    'security_policies',
    'audit_logs'
  )
ORDER BY t.table_name;


-- ----------------------------------------------------------------------------
-- SECTION 2: Primary Keys, Foreign Keys, and Constraints Audit
-- ----------------------------------------------------------------------------
SELECT 
    conrelid::regclass::text AS source_table,
    conname AS constraint_name,
    CASE contype
        WHEN 'p' THEN 'PRIMARY KEY'
        WHEN 'f' THEN 'FOREIGN KEY'
        WHEN 'u' THEN 'UNIQUE'
        WHEN 'c' THEN 'CHECK'
        ELSE contype::text
    END AS constraint_type,
    confrelid::regclass::text AS referenced_table,
    pg_get_constraintdef(c.oid) AS constraint_definition
FROM pg_constraint c
JOIN pg_namespace n ON n.oid = c.connamespace
WHERE n.nspname = 'public'
  AND conrelid::regclass::text IN (
    'public.profiles',
    'public.organizations',
    'public.organization_members',
    'public.protected_apps',
    'public.login_events',
    'public.risk_assessments',
    'public.security_policies',
    'public.audit_logs'
  )
ORDER BY conrelid::regclass::text, contype, conname;


-- ----------------------------------------------------------------------------
-- SECTION 3: Performance & Velocity Index Audit
-- ----------------------------------------------------------------------------
SELECT 
    tablename AS table_name,
    indexname AS index_name,
    indexdef AS index_definition
FROM pg_indexes
WHERE schemaname = 'public'
  AND tablename IN (
    'profiles',
    'organizations',
    'organization_members',
    'protected_apps',
    'login_events',
    'risk_assessments',
    'security_policies',
    'audit_logs'
  )
ORDER BY tablename, indexname;


-- ----------------------------------------------------------------------------
-- SECTION 4: Row Level Security (RLS) Enablement Status
-- ----------------------------------------------------------------------------
SELECT 
    c.relname AS table_name,
    c.relrowsecurity AS rls_enabled,
    c.relforcerowsecurity AS force_rls_enabled,
    CASE 
        WHEN c.relrowsecurity THEN 'PASS: RLS Enforced'
        ELSE 'CRITICAL FAIL: RLS Disabled'
    END AS rls_status
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relname IN (
    'profiles',
    'organizations',
    'organization_members',
    'protected_apps',
    'login_events',
    'risk_assessments',
    'security_policies',
    'audit_logs'
  )
ORDER BY c.relname;


-- ----------------------------------------------------------------------------
-- SECTION 5: Existing RLS Policies Detail Audit
-- ----------------------------------------------------------------------------
SELECT 
    schemaname,
    tablename AS table_name,
    policyname AS policy_name,
    permissive,
    roles,
    cmd AS command,
    qual AS using_expression,
    with_check AS with_check_expression
FROM pg_policies
WHERE schemaname = 'public'
ORDER BY tablename, policyname;


-- ----------------------------------------------------------------------------
-- SECTION 6: Trigger & Security Definer Function Configurations
-- ----------------------------------------------------------------------------
SELECT 
    p.proname AS function_name,
    pg_get_function_identity_arguments(p.oid) AS argument_types,
    p.prosecdef AS is_security_definer,
    array_to_string(p.proconfig, ', ') AS search_path_configuration,
    has_function_privilege('anon', p.oid, 'EXECUTE') AS anon_can_execute,
    has_function_privilege('authenticated', p.oid, 'EXECUTE') AS authenticated_can_execute,
    has_function_privilege('service_role', p.oid, 'EXECUTE') AS service_role_can_execute
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public'
  AND p.proname IN (
    'get_user_org_role',
    'is_org_member',
    'handle_organization_created',
    'prevent_audit_log_modification',
    'rls_auto_enable'
  )
ORDER BY p.proname;

-- Trigger Audit
SELECT 
    event_object_table AS table_name,
    trigger_name,
    event_manipulation AS event_type,
    action_timing AS timing,
    action_statement
FROM information_schema.triggers
WHERE trigger_schema = 'public'
  AND trigger_name IN ('trg_org_auto_owner', 'trg_protect_audit_logs')
ORDER BY event_object_table, trigger_name;


-- ----------------------------------------------------------------------------
-- SECTION 7: Table Privileges by Role (anon, authenticated, service_role)
-- ----------------------------------------------------------------------------
SELECT 
    table_name,
    grantee,
    privilege_type,
    is_grantable
FROM information_schema.table_privileges
WHERE table_schema = 'public'
  AND grantee IN ('anon', 'authenticated', 'service_role')
  AND table_name IN (
    'profiles',
    'organizations',
    'organization_members',
    'protected_apps',
    'login_events',
    'risk_assessments',
    'security_policies',
    'audit_logs'
  )
ORDER BY table_name, grantee, privilege_type;


-- ----------------------------------------------------------------------------
-- SECTION 8: Database Connection Role & RLS Bypass Verification
-- ----------------------------------------------------------------------------
-- Identifies whether the connection role (e.g. postgres, authenticator, service_role)
-- possesses the BYPASSRLS or superuser attributes.
SELECT 
    r.rolname AS role_name,
    r.rolsuper AS is_superuser,
    r.rolbypassrls AS bypasses_rls,
    r.rolcanlogin AS can_login,
    r.rolinherit AS inherits_privileges,
    CASE 
        WHEN r.rolbypassrls OR r.rolsuper THEN 'WARNING: Role bypasses RLS (Application-level tenant filtering strictly required)'
        ELSE 'INFO: Role is subject to standard RLS policies'
    END AS rls_security_implication
FROM pg_roles r
WHERE r.rolname IN (
    'postgres',
    'authenticator',
    'authenticated',
    'anon',
    'service_role',
    current_user
)
ORDER BY r.rolname;
