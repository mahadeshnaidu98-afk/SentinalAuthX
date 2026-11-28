-- SentinelAuth X — Hardened Multi-Tenant Schema & Row Level Security (RLS)
-- Migration: 20261029000000_secure_multi_tenant_schema.sql
-- Target Project: hoptfiesjrpujeizmwdw
--
-- Execution Order:
--   1. Table Definitions & Constraints (Base relations must exist before functions/policies)
--   2. Performance & Foreign Key Indexes
--   3. Helper Functions & Permissions (is_org_member, get_user_org_role)
--   4. Automatic Triggers & Guard Functions (Atomic ownership & audit immutability)
--   5. Row Level Security Enablement (All 8 tables)
--   6. Row Level Security Policies (RBAC, isolation, privilege escalation prevention)
--
-- Security Enhancements:
--   1. Atomic initial owner provisioning via SECURITY DEFINER trigger on organizations insert.
--   2. Elimination of circular RLS deadlocks between organizations and organization_members.
--   3. Composite foreign keys preventing cross-tenant foreign key references.
--   4. Immutable audit logs enforced via database-level trigger.
--   5. Strict self-promotion block (user_id != auth.uid() on member role updates).
--   6. Isolated search_path (public, auth, pg_temp) on all helper functions.

-- ============================================================================
-- 1. Table Definitions & Constraints
-- ============================================================================

-- 1. PROFILES (Extends auth.users)
CREATE TABLE IF NOT EXISTS public.profiles (
    id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    display_name TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. ORGANIZATIONS (Tenant Root)
CREATE TABLE IF NOT EXISTS public.organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL CHECK (char_length(trim(name)) >= 2 AND char_length(name) <= 120),
    created_by UUID REFERENCES auth.users(id) ON DELETE SET NULL DEFAULT auth.uid(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 3. ORGANIZATION MEMBERS (Multi-Tenant RBAC)
CREATE TABLE IF NOT EXISTS public.organization_members (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'analyst', 'viewer')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_organization_members UNIQUE (organization_id, user_id)
);

-- 4. PROTECTED APPS
CREATE TABLE IF NOT EXISTS public.protected_apps (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (char_length(trim(name)) >= 1 AND char_length(name) <= 100),
    app_type TEXT NOT NULL CHECK (app_type IN ('web_app', 'api_service', 'sso_saml', 'oidc_client', 'internal_portal')),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_by UUID REFERENCES auth.users(id) ON DELETE SET NULL DEFAULT auth.uid(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_protected_apps_org_id UNIQUE (organization_id, id)
);

-- 5. LOGIN EVENTS
CREATE TABLE IF NOT EXISTS public.login_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    protected_app_id UUID,
    user_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
    ip_address TEXT,
    device JSONB NOT NULL DEFAULT '{}'::jsonb,
    location JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL CHECK (status IN ('SUCCESS', 'CHALLENGED', 'FLAGGED', 'BLOCKED', 'FAILED')),
    timestamp TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_login_events_org_id UNIQUE (organization_id, id),
    CONSTRAINT fk_login_events_protected_app FOREIGN KEY (organization_id, protected_app_id)
        REFERENCES public.protected_apps(organization_id, id) ON DELETE SET NULL (protected_app_id)
);

-- 6. RISK ASSESSMENTS
CREATE TABLE IF NOT EXISTS public.risk_assessments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    login_event_id UUID,
    risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    recommended_action TEXT NOT NULL CHECK (recommended_action IN ('ALLOW', 'STEP_UP_CHALLENGE', 'FLAG_FOR_REVIEW', 'BLOCK')),
    triggered_factors JSONB NOT NULL DEFAULT '[]'::jsonb,
    explanation TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_risk_assessments_org_id UNIQUE (organization_id, id),
    CONSTRAINT fk_risk_assessments_login_event FOREIGN KEY (organization_id, login_event_id)
        REFERENCES public.login_events(organization_id, id) ON DELETE CASCADE
);

-- 7. SECURITY POLICIES
CREATE TABLE IF NOT EXISTS public.security_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (char_length(trim(name)) >= 1 AND char_length(name) <= 150),
    description TEXT,
    is_enabled BOOLEAN NOT NULL DEFAULT true,
    enforcement_mode TEXT NOT NULL CHECK (enforcement_mode IN ('ENFORCE', 'MONITOR', 'DISABLED')),
    configuration JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_by UUID REFERENCES auth.users(id) ON DELETE SET NULL DEFAULT auth.uid(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 8. AUDIT LOGS (Append-Only Immutable Audit Trail)
CREATE TABLE IF NOT EXISTS public.audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID REFERENCES public.organizations(id) ON DELETE CASCADE,
    actor_id UUID REFERENCES auth.users(id) ON DELETE SET NULL DEFAULT auth.uid(),
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT now()
);


-- ============================================================================
-- 2. Performance & Foreign Key Indexes
-- ============================================================================

CREATE INDEX IF NOT EXISTS idx_org_members_org_id ON public.organization_members(organization_id);
CREATE INDEX IF NOT EXISTS idx_org_members_user_id ON public.organization_members(user_id);
CREATE INDEX IF NOT EXISTS idx_protected_apps_org ON public.protected_apps(organization_id);
CREATE INDEX IF NOT EXISTS idx_login_events_org_time ON public.login_events(organization_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_login_events_user ON public.login_events(user_id);
CREATE INDEX IF NOT EXISTS idx_risk_assessments_org ON public.risk_assessments(organization_id);
CREATE INDEX IF NOT EXISTS idx_risk_assessments_event ON public.risk_assessments(login_event_id);
CREATE INDEX IF NOT EXISTS idx_security_policies_org ON public.security_policies(organization_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_org_time ON public.audit_logs(organization_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON public.audit_logs(actor_id);


-- ============================================================================
-- 3. Helper Functions & Permissions (Created after organization_members exists)
-- ============================================================================

-- Fast lookup for current user's membership role in a given organization
CREATE OR REPLACE FUNCTION public.get_user_org_role(lookup_org_id UUID)
RETURNS TEXT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, auth, pg_temp
AS $$
  SELECT role FROM public.organization_members
  WHERE organization_id = lookup_org_id AND user_id = auth.uid()
  LIMIT 1;
$$;

-- Check if current authenticated user belongs to an organization
CREATE OR REPLACE FUNCTION public.is_org_member(lookup_org_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, auth, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.organization_members
    WHERE organization_id = lookup_org_id AND user_id = auth.uid()
  );
$$;

-- Helper permissions: Revoke from PUBLIC & anon; allow authenticated & service_role
REVOKE EXECUTE ON FUNCTION public.get_user_org_role(UUID) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.get_user_org_role(UUID) TO authenticated, service_role;

REVOKE EXECUTE ON FUNCTION public.is_org_member(UUID) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.is_org_member(UUID) TO authenticated, service_role;


-- ============================================================================
-- 4. Automatic Triggers & Guard Functions (Atomic Ownership & Audit Immutability)
-- ============================================================================

-- A. Auto-provision creator as Organization Owner upon creation
CREATE OR REPLACE FUNCTION public.handle_organization_created()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, auth, pg_temp
AS $$
BEGIN
    IF NEW.created_by IS NOT NULL THEN
        INSERT INTO public.organization_members (organization_id, user_id, role)
        VALUES (NEW.id, NEW.created_by, 'owner')
        ON CONFLICT (organization_id, user_id) DO NOTHING;
    END IF;
    RETURN NEW;
END;
$$;

-- Trigger permissions: internal execution only
REVOKE EXECUTE ON FUNCTION public.handle_organization_created() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.handle_organization_created() TO service_role;

DROP TRIGGER IF EXISTS trg_org_auto_owner ON public.organizations;
CREATE TRIGGER trg_org_auto_owner
AFTER INSERT ON public.organizations
FOR EACH ROW EXECUTE FUNCTION public.handle_organization_created();

-- B. Strict Immutability Guard on Audit Logs
CREATE OR REPLACE FUNCTION public.prevent_audit_log_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'Audit logs are immutable security records and cannot be updated or deleted.';
END;
$$;

-- Trigger permissions: internal execution only
REVOKE EXECUTE ON FUNCTION public.prevent_audit_log_modification() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.prevent_audit_log_modification() TO service_role;

DROP TRIGGER IF EXISTS trg_protect_audit_logs ON public.audit_logs;
CREATE TRIGGER trg_protect_audit_logs
BEFORE UPDATE OR DELETE ON public.audit_logs
FOR EACH ROW EXECUTE FUNCTION public.prevent_audit_log_modification();


-- ============================================================================
-- 5. Row Level Security Enablement
-- ============================================================================

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organization_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.protected_apps ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.login_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.risk_assessments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;


-- ============================================================================
-- 6. Row Level Security Policies
-- ============================================================================

-- ----------------------------------------------------------------------------
-- PROFILES POLICIES
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS "profiles_select_own_or_org_admin" ON public.profiles;
CREATE POLICY "profiles_select_own_or_org_admin" ON public.profiles
    FOR SELECT TO authenticated
    USING (
        id = auth.uid()
        OR EXISTS (
            SELECT 1 FROM public.organization_members om_self
            JOIN public.organization_members om_target ON om_self.organization_id = om_target.organization_id
            WHERE om_self.user_id = auth.uid()
              AND om_target.user_id = profiles.id
              AND om_self.role IN ('owner', 'admin')
        )
    );

DROP POLICY IF EXISTS "profiles_update_own" ON public.profiles;
CREATE POLICY "profiles_update_own" ON public.profiles
    FOR UPDATE TO authenticated
    USING (id = auth.uid())
    WITH CHECK (id = auth.uid());

DROP POLICY IF EXISTS "profiles_insert_own" ON public.profiles;
CREATE POLICY "profiles_insert_own" ON public.profiles
    FOR INSERT TO authenticated
    WITH CHECK (id = auth.uid());

-- ----------------------------------------------------------------------------
-- ORGANIZATIONS POLICIES
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS "orgs_select_members" ON public.organizations;
CREATE POLICY "orgs_select_members" ON public.organizations
    FOR SELECT TO authenticated
    USING (public.is_org_member(id));

DROP POLICY IF EXISTS "orgs_insert_authenticated" ON public.organizations;
CREATE POLICY "orgs_insert_authenticated" ON public.organizations
    FOR INSERT TO authenticated
    WITH CHECK (created_by = auth.uid());

DROP POLICY IF EXISTS "orgs_update_admin_owner" ON public.organizations;
CREATE POLICY "orgs_update_admin_owner" ON public.organizations
    FOR UPDATE TO authenticated
    USING (public.get_user_org_role(id) IN ('owner', 'admin'))
    WITH CHECK (public.get_user_org_role(id) IN ('owner', 'admin'));

DROP POLICY IF EXISTS "orgs_delete_owner" ON public.organizations;
CREATE POLICY "orgs_delete_owner" ON public.organizations
    FOR DELETE TO authenticated
    USING (public.get_user_org_role(id) = 'owner');

-- ----------------------------------------------------------------------------
-- ORGANIZATION MEMBERS POLICIES (RBAC & Privilege Escalation Prevention)
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS "org_members_select" ON public.organization_members;
CREATE POLICY "org_members_select" ON public.organization_members
    FOR SELECT TO authenticated
    USING (public.is_org_member(organization_id));

DROP POLICY IF EXISTS "org_members_insert" ON public.organization_members;
CREATE POLICY "org_members_insert" ON public.organization_members
    FOR INSERT TO authenticated
    WITH CHECK (
        -- Owners can add any role; Admins can only add non-owners (analyst, viewer, admin)
        public.get_user_org_role(organization_id) = 'owner'
        OR (public.get_user_org_role(organization_id) = 'admin' AND role != 'owner')
    );

DROP POLICY IF EXISTS "org_members_update" ON public.organization_members;
CREATE POLICY "org_members_update" ON public.organization_members
    FOR UPDATE TO authenticated
    USING (
        -- Self-promotion / self-modification strictly denied
        user_id != auth.uid()
        AND (
            public.get_user_org_role(organization_id) = 'owner'
            OR (public.get_user_org_role(organization_id) = 'admin' AND role != 'owner')
        )
    )
    WITH CHECK (
        user_id != auth.uid()
        AND (
            public.get_user_org_role(organization_id) = 'owner'
            OR (public.get_user_org_role(organization_id) = 'admin' AND role != 'owner')
        )
    );

DROP POLICY IF EXISTS "org_members_delete" ON public.organization_members;
CREATE POLICY "org_members_delete" ON public.organization_members
    FOR DELETE TO authenticated
    USING (
        -- Members can depart an organization
        user_id = auth.uid()
        -- Owners can remove anyone
        OR public.get_user_org_role(organization_id) = 'owner'
        -- Admins can remove non-owners
        OR (public.get_user_org_role(organization_id) = 'admin' AND role != 'owner')
    );

-- ----------------------------------------------------------------------------
-- PROTECTED APPS POLICIES
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS "protected_apps_select" ON public.protected_apps;
CREATE POLICY "protected_apps_select" ON public.protected_apps
    FOR SELECT TO authenticated
    USING (public.is_org_member(organization_id));

DROP POLICY IF EXISTS "protected_apps_admin_insert" ON public.protected_apps;
CREATE POLICY "protected_apps_admin_insert" ON public.protected_apps
    FOR INSERT TO authenticated
    WITH CHECK (public.get_user_org_role(organization_id) IN ('owner', 'admin'));

DROP POLICY IF EXISTS "protected_apps_admin_update" ON public.protected_apps;
CREATE POLICY "protected_apps_admin_update" ON public.protected_apps
    FOR UPDATE TO authenticated
    USING (public.get_user_org_role(organization_id) IN ('owner', 'admin'))
    WITH CHECK (public.get_user_org_role(organization_id) IN ('owner', 'admin'));

DROP POLICY IF EXISTS "protected_apps_admin_delete" ON public.protected_apps;
CREATE POLICY "protected_apps_admin_delete" ON public.protected_apps
    FOR DELETE TO authenticated
    USING (public.get_user_org_role(organization_id) IN ('owner', 'admin'));

-- ----------------------------------------------------------------------------
-- LOGIN EVENTS POLICIES (Immutable Audit Stream)
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS "login_events_select" ON public.login_events;
CREATE POLICY "login_events_select" ON public.login_events
    FOR SELECT TO authenticated
    USING (public.is_org_member(organization_id));

DROP POLICY IF EXISTS "login_events_insert" ON public.login_events;
CREATE POLICY "login_events_insert" ON public.login_events
    FOR INSERT TO authenticated
    WITH CHECK (public.get_user_org_role(organization_id) IN ('owner', 'admin', 'analyst'));

DROP POLICY IF EXISTS "login_events_delete_owner" ON public.login_events;
CREATE POLICY "login_events_delete_owner" ON public.login_events
    FOR DELETE TO authenticated
    USING (public.get_user_org_role(organization_id) = 'owner');

-- ----------------------------------------------------------------------------
-- RISK ASSESSMENTS POLICIES (Immutable Risk Decisions)
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS "risk_assessments_select" ON public.risk_assessments;
CREATE POLICY "risk_assessments_select" ON public.risk_assessments
    FOR SELECT TO authenticated
    USING (public.is_org_member(organization_id));

DROP POLICY IF EXISTS "risk_assessments_insert" ON public.risk_assessments;
CREATE POLICY "risk_assessments_insert" ON public.risk_assessments
    FOR INSERT TO authenticated
    WITH CHECK (public.get_user_org_role(organization_id) IN ('owner', 'admin', 'analyst'));

DROP POLICY IF EXISTS "risk_assessments_delete_owner" ON public.risk_assessments;
CREATE POLICY "risk_assessments_delete_owner" ON public.risk_assessments
    FOR DELETE TO authenticated
    USING (public.get_user_org_role(organization_id) = 'owner');

-- ----------------------------------------------------------------------------
-- SECURITY POLICIES POLICIES
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS "security_policies_select" ON public.security_policies;
CREATE POLICY "security_policies_select" ON public.security_policies
    FOR SELECT TO authenticated
    USING (public.is_org_member(organization_id));

DROP POLICY IF EXISTS "security_policies_admin_insert" ON public.security_policies;
CREATE POLICY "security_policies_admin_insert" ON public.security_policies
    FOR INSERT TO authenticated
    WITH CHECK (public.get_user_org_role(organization_id) IN ('owner', 'admin'));

DROP POLICY IF EXISTS "security_policies_admin_update" ON public.security_policies;
CREATE POLICY "security_policies_admin_update" ON public.security_policies
    FOR UPDATE TO authenticated
    USING (public.get_user_org_role(organization_id) IN ('owner', 'admin'))
    WITH CHECK (public.get_user_org_role(organization_id) IN ('owner', 'admin'));

DROP POLICY IF EXISTS "security_policies_admin_delete" ON public.security_policies;
CREATE POLICY "security_policies_admin_delete" ON public.security_policies
    FOR DELETE TO authenticated
    USING (public.get_user_org_role(organization_id) IN ('owner', 'admin'));

-- ----------------------------------------------------------------------------
-- AUDIT LOGS POLICIES (Append-Only Audit Trail)
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS "audit_logs_select" ON public.audit_logs;
CREATE POLICY "audit_logs_select" ON public.audit_logs
    FOR SELECT TO authenticated
    USING (public.get_user_org_role(organization_id) IN ('owner', 'admin', 'analyst'));

DROP POLICY IF EXISTS "audit_logs_insert" ON public.audit_logs;
CREATE POLICY "audit_logs_insert" ON public.audit_logs
    FOR INSERT TO authenticated
    WITH CHECK (
        public.is_org_member(organization_id)
        AND (actor_id = auth.uid() OR actor_id IS NULL)
    );
