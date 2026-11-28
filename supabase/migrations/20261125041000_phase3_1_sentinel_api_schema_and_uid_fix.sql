-- ============================================================================
-- SentinelAuth X — Phase 3.1 Follow-up Migration
-- Migration: 20261125041000_phase3_1_sentinel_api_schema_and_uid_fix.sql
-- Fixes:
--   1. Grants USAGE ON SCHEMA public and EXECUTE on helper predicates to sentinel_api.
--   2. Introduces `public.current_actor_uid()` so RLS policies under `sentinel_api`
--      do not fail with `permission denied for schema auth`.
--   3. Updates `is_active_tenant_context` and RLS policies to use `public.current_actor_uid()`.
-- ============================================================================

-- 1. Schema & Helper Function Privileges for sentinel_api
GRANT USAGE ON SCHEMA public TO sentinel_api;
GRANT EXECUTE ON FUNCTION public.is_org_member(uuid) TO sentinel_api, authenticated, postgres;
GRANT EXECUTE ON FUNCTION public.get_user_org_role(uuid) TO sentinel_api, authenticated, postgres;

-- 2. Auth-schema-independent actor UUID resolver (compatible with both Supabase JWT and set_tenant_context)
CREATE OR REPLACE FUNCTION public.current_actor_uid()
RETURNS uuid
LANGUAGE sql
STABLE
SET search_path = public, pg_temp
AS $$
    SELECT COALESCE(
        NULLIF(current_setting('request.jwt.claim.sub', true), ''),
        (NULLIF(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')
    )::uuid;
$$;

REVOKE ALL ON FUNCTION public.current_actor_uid() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.current_actor_uid() TO sentinel_api, authenticated, postgres;

-- Update is_org_member & get_user_org_role to use current_actor_uid()
CREATE OR REPLACE FUNCTION public.is_org_member(lookup_org_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.organization_members
        WHERE organization_id = lookup_org_id
          AND user_id = public.current_actor_uid()
    );
$$;

CREATE OR REPLACE FUNCTION public.get_user_org_role(lookup_org_id uuid)
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT role FROM public.organization_members
    WHERE organization_id = lookup_org_id
      AND user_id = public.current_actor_uid()
    LIMIT 1;
$$;

-- 3. Update Fail-Closed Tenant Context Predicate to avoid touching `auth` schema directly
CREATE OR REPLACE FUNCTION public.is_active_tenant_context(p_org_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SET search_path = public, pg_temp
AS $$
    SELECT
        p_org_id IS NOT NULL
        AND (SELECT public.current_actor_uid()) IS NOT NULL
        AND public.is_org_member(p_org_id)
        AND (
            current_user <> 'sentinel_api'
            OR p_org_id = NULLIF(current_setting('app.current_organization_id', true), '')::uuid
        );
$$;

REVOKE ALL ON FUNCTION public.is_active_tenant_context(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.is_active_tenant_context(uuid) TO sentinel_api, authenticated, postgres;

-- 4. Update policies that referenced auth.uid() directly
DROP POLICY IF EXISTS "profiles_select_own_or_org_admin" ON public.profiles;
CREATE POLICY "profiles_select_own_or_org_admin" ON public.profiles
    FOR SELECT TO authenticated, sentinel_api
    USING (
        id = (SELECT public.current_actor_uid())
        OR EXISTS (
            SELECT 1 FROM public.organization_members om_self
            JOIN public.organization_members om_target ON om_self.organization_id = om_target.organization_id
            WHERE om_self.user_id = (SELECT public.current_actor_uid())
              AND om_target.user_id = profiles.id
              AND om_self.role IN ('owner', 'admin')
              AND (
                  current_user <> 'sentinel_api'
                  OR om_self.organization_id = NULLIF(current_setting('app.current_organization_id', true), '')::uuid
              )
        )
    );

DROP POLICY IF EXISTS "org_members_update" ON public.organization_members;
CREATE POLICY "org_members_update" ON public.organization_members
    FOR UPDATE TO authenticated, sentinel_api
    USING (
        public.is_active_tenant_context(organization_id)
        AND user_id <> (SELECT public.current_actor_uid())
        AND (
            public.get_user_org_role(organization_id) = 'owner'
            OR (public.get_user_org_role(organization_id) = 'admin' AND role <> 'owner')
        )
    )
    WITH CHECK (
        public.is_active_tenant_context(organization_id)
        AND user_id <> (SELECT public.current_actor_uid())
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
            user_id = (SELECT public.current_actor_uid())
            OR public.get_user_org_role(organization_id) = 'owner'
            OR (public.get_user_org_role(organization_id) = 'admin' AND role <> 'owner')
        )
    );

DROP POLICY IF EXISTS "login_events_select" ON public.login_events;
CREATE POLICY "login_events_select" ON public.login_events
    FOR SELECT TO authenticated, sentinel_api
    USING (
        public.is_active_tenant_context(organization_id)
        OR (current_user <> 'sentinel_api' AND user_id = (SELECT public.current_actor_uid()))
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
                OR user_id = (SELECT public.current_actor_uid())
            )
        )
    );

DROP POLICY IF EXISTS "audit_logs_insert" ON public.audit_logs;
CREATE POLICY "audit_logs_insert" ON public.audit_logs
    FOR INSERT TO authenticated, sentinel_api
    WITH CHECK (
        public.is_active_tenant_context(organization_id)
        AND (actor_id = (SELECT public.current_actor_uid()) OR actor_id IS NULL)
    );

DROP POLICY IF EXISTS "mfa_recovery_codes_user_scoped" ON public.mfa_recovery_codes;
CREATE POLICY "mfa_recovery_codes_user_scoped" ON public.mfa_recovery_codes
    FOR ALL TO authenticated, sentinel_api
    USING (
        public.is_active_tenant_context(organization_id)
        AND (
            user_id = (SELECT public.current_actor_uid())
            OR public.get_user_org_role(organization_id) IN ('owner', 'admin')
        )
    )
    WITH CHECK (
        public.is_active_tenant_context(organization_id)
        AND (
            user_id = (SELECT public.current_actor_uid())
            OR public.get_user_org_role(organization_id) IN ('owner', 'admin')
        )
    );
