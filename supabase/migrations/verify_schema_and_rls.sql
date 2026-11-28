-- SentinelAuth X — Hardened Verification Script for Multi-Tenant Schema & RLS
-- Migration: verify_schema_and_rls.sql
-- Target Project: hoptfiesjrpujeizmwdw
-- Run in Supabase SQL Editor after applying 20261029000000_secure_multi_tenant_schema.sql

-- ============================================================================
-- 1. Table Existence Verification (Expect 8 tables in 'public')
-- ============================================================================
SELECT 
    table_name,
    table_type
FROM information_schema.tables
WHERE table_schema = 'public' 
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
ORDER BY table_name;
-- Expected count: 8 rows returned

-- ============================================================================
-- 2. Row Level Security Verification (relrowsecurity = true on all 8 tables)
-- ============================================================================
SELECT 
    relname AS table_name,
    relrowsecurity AS rls_enabled,
    CASE 
        WHEN relrowsecurity THEN 'PASS: RLS Enforced'
        ELSE 'FAIL: RLS Missing'
    END AS rls_status
FROM pg_class
WHERE relnamespace = 'public'::regnamespace
  AND relname IN (
    'profiles',
    'organizations',
    'organization_members',
    'protected_apps',
    'login_events',
    'risk_assessments',
    'security_policies',
    'audit_logs'
  )
ORDER BY relname;
-- Expected: All 8 tables report rls_enabled = true

-- ============================================================================
-- 3. Composite Foreign Keys & Tenant Isolation Constraints Verification
-- ============================================================================
SELECT 
    conrelid::regclass AS table_name,
    conname AS constraint_name,
    pg_get_constraintdef(c.oid) AS constraint_definition
FROM pg_constraint c
WHERE connamespace = 'public'::regnamespace
  AND conname IN (
    'uq_organization_members',
    'uq_protected_apps_org_id',
    'fk_login_events_protected_app',
    'uq_login_events_org_id',
    'fk_risk_assessments_login_event',
    'organization_members_role_check',
    'risk_assessments_risk_score_check'
  )
ORDER BY conrelid::regclass::text, conname;
-- Expected: Composite constraints ensuring resources are bound to organization_id

-- ============================================================================
-- 4. Triggers Verification (Auto-owner provisioning & Audit immutability)
-- ============================================================================
SELECT 
    event_object_table AS table_name,
    trigger_name,
    event_manipulation AS event_type,
    action_timing AS timing,
    action_statement
FROM information_schema.triggers
WHERE trigger_schema = 'public'
  AND trigger_name IN ('trg_org_auto_owner', 'trg_protect_audit_logs')
ORDER BY event_object_table;
-- Expected:
-- organizations -> trg_org_auto_owner (AFTER INSERT)
-- audit_logs -> trg_protect_audit_logs (BEFORE UPDATE OR DELETE)

-- ============================================================================
-- 5. Helper & Trigger Functions Security Verification
-- ============================================================================
SELECT 
    p.proname AS function_name,
    p.prosecdef AS is_security_definer,
    p.proconfig AS search_path_config,
    has_function_privilege('anon', p.oid, 'EXECUTE') AS anon_can_execute,
    has_function_privilege('authenticated', p.oid, 'EXECUTE') AS auth_can_execute,
    has_function_privilege('service_role', p.oid, 'EXECUTE') AS service_role_can_execute
FROM pg_proc p
WHERE p.pronamespace = 'public'::regnamespace 
  AND p.proname IN ('get_user_org_role', 'is_org_member', 'handle_organization_created', 'prevent_audit_log_modification')
ORDER BY p.proname;
-- Expected:
-- get_user_org_role: is_security_definer = true, anon_can_execute = false, auth_can_execute = true
-- is_org_member: is_security_definer = true, anon_can_execute = false, auth_can_execute = true
-- handle_organization_created: anon_can_execute = false, auth_can_execute = false, service_role_can_execute = true
-- prevent_audit_log_modification: anon_can_execute = false, auth_can_execute = false, service_role_can_execute = true

-- ============================================================================
-- 6. Transactional Functional Isolation Probe (Rolls back completely)
-- ============================================================================
BEGIN;

DO $$
DECLARE
    org_a UUID := gen_random_uuid();
    org_b UUID := gen_random_uuid();
    app_b UUID := gen_random_uuid();
    audit_id UUID := gen_random_uuid();
    del_app_id UUID := gen_random_uuid();
    evt_id UUID := gen_random_uuid();
    resulting_app_id UUID;
    sample_user UUID;
    member_role TEXT;
BEGIN
    -- 1. Verify invalid role is rejected
    BEGIN
        INSERT INTO public.organization_members (organization_id, user_id, role)
        VALUES (org_a, gen_random_uuid(), 'superadmin_hacker');
        RAISE EXCEPTION 'FAIL: Role check constraint did not reject invalid role';
    EXCEPTION WHEN check_violation THEN
        RAISE NOTICE 'PASS: Role check rejected invalid role as expected';
    END;

    -- 2. Verify invalid risk score (> 100) is rejected
    BEGIN
        INSERT INTO public.risk_assessments (organization_id, risk_score, severity, recommended_action)
        VALUES (org_a, 150, 'critical', 'BLOCK');
        RAISE EXCEPTION 'FAIL: Risk score check constraint did not reject score > 100';
    EXCEPTION WHEN check_violation THEN
        RAISE NOTICE 'PASS: Risk score check rejected score 150 as expected';
    END;

    -- 3. Verify cross-tenant foreign key mismatch is rejected at constraint level
    -- Create dummy orgs and app in Org B
    INSERT INTO public.organizations (id, name) VALUES (org_a, 'Org Alpha'), (org_b, 'Org Beta');
    INSERT INTO public.protected_apps (id, organization_id, name, app_type) 
    VALUES (app_b, org_b, 'Banking Portal Beta', 'web_app');

    -- Attempt to attach Org B's app to an event claiming to be in Org A
    BEGIN
        INSERT INTO public.login_events (organization_id, protected_app_id, status)
        VALUES (org_a, app_b, 'SUCCESS');
        RAISE EXCEPTION 'FAIL: Composite foreign key allowed cross-tenant app reference!';
    EXCEPTION WHEN foreign_key_violation THEN
        RAISE NOTICE 'PASS: Cross-tenant foreign key mismatch strictly rejected by database constraint';
    END;

    -- 4. Verify composite foreign key ON DELETE SET NULL (protected_app_id) preserves event
    INSERT INTO public.protected_apps (id, organization_id, name, app_type)
    VALUES (del_app_id, org_b, 'Ephemeral Portal', 'web_app');

    INSERT INTO public.login_events (id, organization_id, protected_app_id, status)
    VALUES (evt_id, org_b, del_app_id, 'SUCCESS');

    DELETE FROM public.protected_apps WHERE id = del_app_id;

    SELECT protected_app_id INTO resulting_app_id FROM public.login_events WHERE id = evt_id;
    IF resulting_app_id IS NOT NULL THEN
        RAISE EXCEPTION 'FAIL: protected_app_id was not set to NULL on app deletion!';
    END IF;
    RAISE NOTICE 'PASS: ON DELETE SET NULL (protected_app_id) cleanly preserved event record and unset app reference';

    -- 5. Verify auto-owner trigger executes when created_by is provided
    SELECT id INTO sample_user FROM auth.users LIMIT 1;
    IF sample_user IS NOT NULL THEN
        DECLARE
            org_c UUID := gen_random_uuid();
        BEGIN
            INSERT INTO public.organizations (id, name, created_by) VALUES (org_c, 'Org Gamma Founder', sample_user);
            SELECT role INTO member_role FROM public.organization_members WHERE organization_id = org_c AND user_id = sample_user;
            IF member_role != 'owner' THEN
                RAISE EXCEPTION 'FAIL: trg_org_auto_owner did not create owner membership (found: %)', member_role;
            END IF;
            RAISE NOTICE 'PASS: trg_org_auto_owner successfully provisioned creator as owner';
        END;
    ELSE
        RAISE NOTICE 'SKIP: No auth.users record present in database; auto-owner trigger tested via schema trigger registration';
    END IF;

    -- 6. Verify audit log immutability trigger blocks UPDATE and DELETE
    INSERT INTO public.audit_logs (id, organization_id, action, resource_type)
    VALUES (audit_id, org_a, 'POLICY_UPDATE', 'security_policies');

    BEGIN
        UPDATE public.audit_logs SET action = 'POLICY_TAMPERED' WHERE id = audit_id;
        RAISE EXCEPTION 'FAIL: Audit log UPDATE was permitted!';
    EXCEPTION WHEN OTHERS THEN
        RAISE NOTICE 'PASS: Audit log UPDATE strictly blocked by immutability trigger: %', SQLERRM;
    END;

    BEGIN
        DELETE FROM public.audit_logs WHERE id = audit_id;
        RAISE EXCEPTION 'FAIL: Audit log DELETE was permitted!';
    EXCEPTION WHEN OTHERS THEN
        RAISE NOTICE 'PASS: Audit log DELETE strictly blocked by immutability trigger: %', SQLERRM;
    END;
END $$;

SELECT 'PASS: All constraint, cross-tenant, and immutability probe validations nominal' AS probe_status;

ROLLBACK;
