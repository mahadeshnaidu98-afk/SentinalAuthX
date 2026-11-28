-- ============================================================================
-- SentinelAuth X — Phase 3.1 RLS, Least-Privilege & Tenant Context Hardening
-- Migration: 20261125040000_phase3_1_rls_and_tenant_context_hardening.sql
-- Remediates:
--   - SEC-P3-001: Enforces FORCE ROW LEVEL SECURITY, tightens per-table CRUD
--     privileges for `sentinel_api`, revokes excess `anon`/`PUBLIC` grants, and
--     scopes all RLS policies to `authenticated, sentinel_api`.
--   - SEC-P3-002: Hardens `set_tenant_context(uuid, uuid)` with server-side
--     organization membership verification, removes NULL default bypass,
--     revokes EXECUTE from PUBLIC/anon/authenticated, and adds fail-closed
--     `is_active_tenant_context(uuid)` enforcement.
-- ============================================================================

-- 1. FORCE ROW LEVEL SECURITY ON ALL PUBLIC TABLES
ALTER TABLE public.organizations FORCE ROW LEVEL SECURITY;
ALTER TABLE public.organization_members FORCE ROW LEVEL SECURITY;
ALTER TABLE public.profiles FORCE ROW LEVEL SECURITY;
ALTER TABLE public.protected_apps FORCE ROW LEVEL SECURITY;
ALTER TABLE public.login_events FORCE ROW LEVEL SECURITY;
ALTER TABLE public.risk_assessments FORCE ROW LEVEL SECURITY;
ALTER TABLE public.security_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs FORCE ROW LEVEL SECURITY;
ALTER TABLE public.trusted_devices FORCE ROW LEVEL SECURITY;
ALTER TABLE public.security_alerts FORCE ROW LEVEL SECURITY;
ALTER TABLE public.auth_challenges FORCE ROW LEVEL SECURITY;
ALTER TABLE public.sentinel_grants FORCE ROW LEVEL SECURITY;
ALTER TABLE public.oauth_authorization_codes FORCE ROW LEVEL SECURITY;
ALTER TABLE public.mfa_recovery_codes FORCE ROW LEVEL SECURITY;
ALTER TABLE public.account_lockouts FORCE ROW LEVEL SECURITY;

-- 2. LEAST-PRIVILEGE TABLE GRANTS
-- Remove all direct table grants from anon and PUBLIC
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon, PUBLIC;

-- Strip DDL/trigger/truncate/reference privileges from application roles
REVOKE TRIGGER, TRUNCATE, REFERENCES ON ALL TABLES IN SCHEMA public FROM authenticated, sentinel_api;

-- Reset and assign strictly minimal CRUD privileges per table for sentinel_api
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM sentinel_api;

GRANT SELECT ON public.organizations TO sentinel_api;
GRANT SELECT ON public.profiles TO sentinel_api;
GRANT SELECT, INSERT, DELETE ON public.organization_members TO sentinel_api;

-- Append-only security telemetry & audit tables (NO UPDATE / DELETE)
GRANT SELECT, INSERT ON public.login_events TO sentinel_api;
GRANT SELECT, INSERT ON public.risk_assessments TO sentinel_api;
GRANT SELECT, INSERT ON public.audit_logs TO sentinel_api;
REVOKE UPDATE, DELETE, TRUNCATE ON public.audit_logs FROM authenticated, sentinel_api, PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON public.risk_assessments FROM authenticated, sentinel_api, PUBLIC;

-- Operational tenant tables
GRANT SELECT, INSERT, UPDATE, DELETE ON public.protected_apps TO sentinel_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.security_policies TO sentinel_api;
GRANT SELECT, INSERT, UPDATE ON public.trusted_devices TO sentinel_api;
GRANT SELECT, INSERT, UPDATE ON public.security_alerts TO sentinel_api;
GRANT SELECT, INSERT, UPDATE ON public.auth_challenges TO sentinel_api;
GRANT SELECT, INSERT, UPDATE ON public.sentinel_grants TO sentinel_api;
GRANT SELECT, INSERT, UPDATE ON public.oauth_authorization_codes TO sentinel_api;
GRANT SELECT, INSERT, UPDATE ON public.mfa_recovery_codes TO sentinel_api;
GRANT SELECT, INSERT, UPDATE ON public.account_lockouts TO sentinel_api;

-- Sequences
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sentinel_api;

-- 3. HARDENED TENANT CONTEXT MANAGEMENT FUNCTIONS
-- Replace signature without DEFAULT NULL so missing org_id cannot bypass validation
DROP FUNCTION IF EXISTS public.set_tenant_context(uuid, uuid);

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
    PERFORM set_config('app.current_user_role', '', true);
END;
$$;

CREATE OR REPLACE FUNCTION public.set_tenant_context(p_user_id uuid, p_org_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, auth, pg_temp
AS $$
DECLARE
    v_role text;
BEGIN
    IF p_user_id IS NULL OR p_org_id IS NULL THEN
        PERFORM public.clear_tenant_context();
        RAISE EXCEPTION 'Unauthorized tenant context: both user_id and organization_id are required.'
            USING ERRCODE = '42501';
    END IF;

    -- Validate genuine server-side membership in organization_members
    SELECT om.role
    INTO v_role
    FROM public.organization_members om
    WHERE om.user_id = p_user_id
      AND om.organization_id = p_org_id
    LIMIT 1;

    IF v_role IS NULL THEN
        PERFORM public.clear_tenant_context();
        RAISE EXCEPTION 'Unauthorized tenant context: user % is not an active member of organization %.', p_user_id, p_org_id
            USING ERRCODE = '42501';
    END IF;

    -- Set transaction-local context (is_local = true ensures automatic reset on commit/rollback)
    PERFORM set_config('request.jwt.claim.sub', p_user_id::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
    PERFORM set_config('app.current_organization_id', p_org_id::text, true);
    PERFORM set_config('app.current_user_role', v_role, true);
END;
$$;

REVOKE ALL ON FUNCTION public.set_tenant_context(uuid, uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.clear_tenant_context() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.set_tenant_context(uuid, uuid) TO sentinel_api, postgres;
GRANT EXECUTE ON FUNCTION public.clear_tenant_context() TO sentinel_api, postgres;

-- 4. FAIL-CLOSED ACTIVE TENANT CONTEXT PREDICATE
CREATE OR REPLACE FUNCTION public.is_active_tenant_context(p_org_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SET search_path = public, auth, pg_temp
AS $$
    SELECT
        p_org_id IS NOT NULL
        AND (SELECT auth.uid()) IS NOT NULL
        AND public.is_org_member(p_org_id)
        AND (
            current_user <> 'sentinel_api'
            OR p_org_id = NULLIF(current_setting('app.current_organization_id', true), '')::uuid
        );
$$;

REVOKE ALL ON FUNCTION public.is_active_tenant_context(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.is_active_tenant_context(uuid) TO sentinel_api, authenticated, postgres;

-- 5. NARROW INTERNAL LOOKUP HELPERS (PRE-CONTEXT RESOLUTION FOR sentinel_api)
CREATE OR REPLACE FUNCTION public.get_user_organizations_internal(p_user_id uuid)
RETURNS TABLE(organization_id uuid, role text)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, auth, pg_temp
AS $$
    SELECT om.organization_id, om.role
    FROM public.organization_members om
    WHERE om.user_id = p_user_id;
$$;

CREATE OR REPLACE FUNCTION public.oauth_lookup_client_internal(p_client_id text)
RETURNS TABLE(
    id uuid,
    organization_id uuid,
    name text,
    app_type text,
    client_id text,
    client_secret_hash text,
    allowed_callback_urls jsonb,
    is_active boolean
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, auth, pg_temp
AS $$
    SELECT
        pa.id,
        pa.organization_id,
        pa.name,
        pa.app_type,
        pa.client_id,
        pa.client_secret_hash,
        pa.allowed_callback_urls,
        pa.is_active
    FROM public.protected_apps pa
    WHERE pa.client_id = p_client_id
    LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION public.oauth_lookup_code_internal(p_code text)
RETURNS TABLE(
    id uuid,
    code text,
    client_id text,
    organization_id uuid,
    user_id uuid,
    redirect_uri text,
    code_challenge text,
    code_challenge_method text,
    session_binding text,
    risk_score integer,
    recommended_action text,
    login_event_id uuid,
    is_consumed boolean,
    expires_at timestamptz
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, auth, pg_temp
AS $$
    SELECT
        oc.id,
        oc.code,
        oc.client_id,
        oc.organization_id,
        oc.user_id,
        oc.redirect_uri,
        oc.code_challenge,
        oc.code_challenge_method,
        oc.session_binding,
        oc.risk_score,
        oc.recommended_action,
        oc.login_event_id,
        oc.is_consumed,
        oc.expires_at
    FROM public.oauth_authorization_codes oc
    WHERE oc.code = p_code
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION public.get_user_organizations_internal(uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.oauth_lookup_client_internal(text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.oauth_lookup_code_internal(text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.get_user_organizations_internal(uuid) TO sentinel_api, postgres;
GRANT EXECUTE ON FUNCTION public.oauth_lookup_client_internal(text) TO sentinel_api, postgres;
GRANT EXECUTE ON FUNCTION public.oauth_lookup_code_internal(text) TO sentinel_api, postgres;

-- 6. UPDATE RLS POLICIES TO ENFORCE ISOLATION FOR BOTH authenticated AND sentinel_api

-- Profiles
DROP POLICY IF EXISTS "profiles_select_own_or_org_admin" ON public.profiles;
CREATE POLICY "profiles_select_own_or_org_admin" ON public.profiles
    FOR SELECT TO authenticated, sentinel_api
    USING (
        id = (SELECT auth.uid())
        OR EXISTS (
            SELECT 1 FROM public.organization_members om_self
            JOIN public.organization_members om_target ON om_self.organization_id = om_target.organization_id
            WHERE om_self.user_id = (SELECT auth.uid())
              AND om_target.user_id = profiles.id
              AND om_self.role IN ('owner', 'admin')
              AND (
                  current_user <> 'sentinel_api'
                  OR om_self.organization_id = NULLIF(current_setting('app.current_organization_id', true), '')::uuid
              )
        )
    );

-- Organizations
DROP POLICY IF EXISTS "orgs_select_members" ON public.organizations;
CREATE POLICY "orgs_select_members" ON public.organizations
    FOR SELECT TO authenticated, sentinel_api
    USING (public.is_active_tenant_context(id));

-- Organization Members
DROP POLICY IF EXISTS "org_members_select" ON public.organization_members;
CREATE POLICY "org_members_select" ON public.organization_members
    FOR SELECT TO authenticated, sentinel_api
    USING (public.is_active_tenant_context(organization_id));

DROP POLICY IF EXISTS "org_members_insert" ON public.organization_members;
CREATE POLICY "org_members_insert" ON public.organization_members
    FOR INSERT TO authenticated, sentinel_api
    WITH CHECK (
        public.is_active_tenant_context(organization_id)
        AND (
            public.get_user_org_role(organization_id) = 'owner'
            OR (public.get_user_org_role(organization_id) = 'admin' AND role <> 'owner')
        )
    );

DROP POLICY IF EXISTS "org_members_update" ON public.organization_members;
CREATE POLICY "org_members_update" ON public.organization_members
    FOR UPDATE TO authenticated, sentinel_api
    USING (
        public.is_active_tenant_context(organization_id)
        AND user_id <> (SELECT auth.uid())
        AND (
            public.get_user_org_role(organization_id) = 'owner'
            OR (public.get_user_org_role(organization_id) = 'admin' AND role <> 'owner')
        )
    )
    WITH CHECK (
        public.is_active_tenant_context(organization_id)
        AND user_id <> (SELECT auth.uid())
        AND (
            public.get_user_org_role(organization_id) = 'owner'
            OR (public.get_user_org_role(organization_id) = 'admin' AND role <> 'owner')
        )
    );

DROP POLICY IF EXISTS "org_members_delete" ON public.organization_members;
CREATE POLICY "org_members_delete" ON public.organization_members
    FOR DELETE TO authenticated, sentinel_api
    USING (
        public.is_active_tenant_context(organization_id)
        AND (
            user_id = (SELECT auth.uid())
            OR public.get_user_org_role(organization_id) = 'owner'
            OR (public.get_user_org_role(organization_id) = 'admin' AND role <> 'owner')
        )
    );

-- Protected Apps
DROP POLICY IF EXISTS "protected_apps_select" ON public.protected_apps;
CREATE POLICY "protected_apps_select" ON public.protected_apps
    FOR SELECT TO authenticated, sentinel_api
    USING (public.is_active_tenant_context(organization_id));

DROP POLICY IF EXISTS "protected_apps_admin_insert" ON public.protected_apps;
CREATE POLICY "protected_apps_admin_insert" ON public.protected_apps
    FOR INSERT TO authenticated, sentinel_api
    WITH CHECK (
        public.is_active_tenant_context(organization_id)
        AND public.get_user_org_role(organization_id) IN ('owner', 'admin')
    );

DROP POLICY IF EXISTS "protected_apps_admin_update" ON public.protected_apps;
CREATE POLICY "protected_apps_admin_update" ON public.protected_apps
    FOR UPDATE TO authenticated, sentinel_api
    USING (
        public.is_active_tenant_context(organization_id)
        AND public.get_user_org_role(organization_id) IN ('owner', 'admin')
    )
    WITH CHECK (
        public.is_active_tenant_context(organization_id)
        AND public.get_user_org_role(organization_id) IN ('owner', 'admin')
    );

DROP POLICY IF EXISTS "protected_apps_admin_delete" ON public.protected_apps;
CREATE POLICY "protected_apps_admin_delete" ON public.protected_apps
    FOR DELETE TO authenticated, sentinel_api
    USING (
        public.is_active_tenant_context(organization_id)
        AND public.get_user_org_role(organization_id) IN ('owner', 'admin')
    );

-- Login Events
DROP POLICY IF EXISTS "login_events_select" ON public.login_events;
CREATE POLICY "login_events_select" ON public.login_events
    FOR SELECT TO authenticated, sentinel_api
    USING (
        public.is_active_tenant_context(organization_id)
        OR (current_user <> 'sentinel_api' AND user_id = (SELECT auth.uid()))
    );

DROP POLICY IF EXISTS "login_events_insert" ON public.login_events;
CREATE POLICY "login_events_insert" ON public.login_events
    FOR INSERT TO authenticated, sentinel_api
    WITH CHECK (
        (current_user <> 'sentinel_api' AND organization_id IS NULL)
        OR (
            public.is_active_tenant_context(organization_id)
            AND (
                public.get_user_org_role(organization_id) IN ('owner', 'admin', 'analyst')
                OR user_id = (SELECT auth.uid())
            )
        )
    );

-- Risk Assessments
DROP POLICY IF EXISTS "risk_assessments_select" ON public.risk_assessments;
CREATE POLICY "risk_assessments_select" ON public.risk_assessments
    FOR SELECT TO authenticated, sentinel_api
    USING (
        public.is_active_tenant_context(organization_id)
        OR (current_user <> 'sentinel_api' AND organization_id IS NULL)
    );

DROP POLICY IF EXISTS "risk_assessments_insert" ON public.risk_assessments;
CREATE POLICY "risk_assessments_insert" ON public.risk_assessments
    FOR INSERT TO authenticated, sentinel_api
    WITH CHECK (
        (current_user <> 'sentinel_api' AND organization_id IS NULL)
        OR public.is_active_tenant_context(organization_id)
    );

-- Security Policies
DROP POLICY IF EXISTS "security_policies_select" ON public.security_policies;
CREATE POLICY "security_policies_select" ON public.security_policies
    FOR SELECT TO authenticated, sentinel_api
    USING (public.is_active_tenant_context(organization_id));

DROP POLICY IF EXISTS "security_policies_admin_insert" ON public.security_policies;
CREATE POLICY "security_policies_admin_insert" ON public.security_policies
    FOR INSERT TO authenticated, sentinel_api
    WITH CHECK (
        public.is_active_tenant_context(organization_id)
        AND public.get_user_org_role(organization_id) IN ('owner', 'admin')
    );

DROP POLICY IF EXISTS "security_policies_admin_update" ON public.security_policies;
CREATE POLICY "security_policies_admin_update" ON public.security_policies
    FOR UPDATE TO authenticated, sentinel_api
    USING (
        public.is_active_tenant_context(organization_id)
        AND public.get_user_org_role(organization_id) IN ('owner', 'admin')
    )
    WITH CHECK (
        public.is_active_tenant_context(organization_id)
        AND public.get_user_org_role(organization_id) IN ('owner', 'admin')
    );

DROP POLICY IF EXISTS "security_policies_admin_delete" ON public.security_policies;
CREATE POLICY "security_policies_admin_delete" ON public.security_policies
    FOR DELETE TO authenticated, sentinel_api
    USING (
        public.is_active_tenant_context(organization_id)
        AND public.get_user_org_role(organization_id) IN ('owner', 'admin')
    );

-- Audit Logs
DROP POLICY IF EXISTS "audit_logs_select" ON public.audit_logs;
CREATE POLICY "audit_logs_select" ON public.audit_logs
    FOR SELECT TO authenticated, sentinel_api
    USING (
        public.is_active_tenant_context(organization_id)
        AND public.get_user_org_role(organization_id) IN ('owner', 'admin', 'analyst')
    );

DROP POLICY IF EXISTS "audit_logs_insert" ON public.audit_logs;
CREATE POLICY "audit_logs_insert" ON public.audit_logs
    FOR INSERT TO authenticated, sentinel_api
    WITH CHECK (
        public.is_active_tenant_context(organization_id)
        AND (actor_id = (SELECT auth.uid()) OR actor_id IS NULL)
    );

-- Trusted Devices
DROP POLICY IF EXISTS "trusted_devices_tenant_select" ON public.trusted_devices;
DROP POLICY IF EXISTS "trusted_devices_tenant_modify" ON public.trusted_devices;
CREATE POLICY "trusted_devices_tenant_all" ON public.trusted_devices
    FOR ALL TO authenticated, sentinel_api
    USING (public.is_active_tenant_context(organization_id))
    WITH CHECK (public.is_active_tenant_context(organization_id));

-- Security Alerts
DROP POLICY IF EXISTS "security_alerts_tenant_select" ON public.security_alerts;
DROP POLICY IF EXISTS "security_alerts_tenant_modify" ON public.security_alerts;
CREATE POLICY "security_alerts_tenant_all" ON public.security_alerts
    FOR ALL TO authenticated, sentinel_api
    USING (public.is_active_tenant_context(organization_id))
    WITH CHECK (public.is_active_tenant_context(organization_id));

-- Auth Challenges
DROP POLICY IF EXISTS "Tenant members can view own organization auth challenges" ON public.auth_challenges;
DROP POLICY IF EXISTS "Tenant members can insert own organization auth challenges" ON public.auth_challenges;
DROP POLICY IF EXISTS "Tenant members can update own organization auth challenges" ON public.auth_challenges;
CREATE POLICY "auth_challenges_tenant_all" ON public.auth_challenges
    FOR ALL TO authenticated, sentinel_api
    USING (public.is_active_tenant_context(organization_id))
    WITH CHECK (public.is_active_tenant_context(organization_id));

-- Sentinel Grants
DROP POLICY IF EXISTS "Tenant members can view own organization grants" ON public.sentinel_grants;
DROP POLICY IF EXISTS "Tenant members can insert own organization grants" ON public.sentinel_grants;
DROP POLICY IF EXISTS "Tenant members can update own organization grants" ON public.sentinel_grants;
CREATE POLICY "sentinel_grants_tenant_all" ON public.sentinel_grants
    FOR ALL TO authenticated, sentinel_api
    USING (public.is_active_tenant_context(organization_id))
    WITH CHECK (public.is_active_tenant_context(organization_id));

-- OAuth Authorization Codes (replace TO public with TO authenticated, sentinel_api)
DROP POLICY IF EXISTS "oauth_codes_org_scoped" ON public.oauth_authorization_codes;
CREATE POLICY "oauth_codes_org_scoped" ON public.oauth_authorization_codes
    FOR ALL TO authenticated, sentinel_api
    USING (public.is_active_tenant_context(organization_id))
    WITH CHECK (public.is_active_tenant_context(organization_id));

-- MFA Recovery Codes (replace TO public with TO authenticated, sentinel_api)
DROP POLICY IF EXISTS "mfa_recovery_codes_user_scoped" ON public.mfa_recovery_codes;
CREATE POLICY "mfa_recovery_codes_user_scoped" ON public.mfa_recovery_codes
    FOR ALL TO authenticated, sentinel_api
    USING (
        public.is_active_tenant_context(organization_id)
        AND (
            user_id = (SELECT auth.uid())
            OR public.get_user_org_role(organization_id) IN ('owner', 'admin')
        )
    )
    WITH CHECK (
        public.is_active_tenant_context(organization_id)
        AND (
            user_id = (SELECT auth.uid())
            OR public.get_user_org_role(organization_id) IN ('owner', 'admin')
        )
    );

-- Account Lockouts (replace TO public with TO authenticated, sentinel_api)
DROP POLICY IF EXISTS "account_lockouts_org_scoped" ON public.account_lockouts;
CREATE POLICY "account_lockouts_org_scoped" ON public.account_lockouts
    FOR ALL TO authenticated, sentinel_api
    USING (public.is_active_tenant_context(organization_id))
    WITH CHECK (public.is_active_tenant_context(organization_id));
