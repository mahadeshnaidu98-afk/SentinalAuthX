-- ============================================================================
-- SENTINELAUTH X — PHASE 3 PRODUCTION HARDENING MIGRATION
-- Migration: 20261125030000_phase3_production_hardening.sql
-- Modules: C (Protected Apps, OAuth PKCE), D (Auth Hardening & Recovery),
--          F (Alert Triage Status)
-- ============================================================================

-- 1. EXTEND protected_apps WITH CLIENT CREDENTIALS AND REDIRECTS
ALTER TABLE public.protected_apps 
    ADD COLUMN IF NOT EXISTS client_id TEXT UNIQUE,
    ADD COLUMN IF NOT EXISTS client_secret_hash TEXT,
    ADD COLUMN IF NOT EXISTS allowed_callback_urls JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT true;

CREATE INDEX IF NOT EXISTS idx_protected_apps_client_id ON public.protected_apps(client_id);

-- 2. CREATE oauth_authorization_codes TABLE FOR PKCE FLOW (RFC 7636)
CREATE TABLE IF NOT EXISTS public.oauth_authorization_codes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code TEXT NOT NULL UNIQUE,
    client_id TEXT NOT NULL,
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL DEFAULT 'S256',
    session_binding TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    recommended_action TEXT NOT NULL DEFAULT 'ALLOW',
    login_event_id UUID REFERENCES public.login_events(id) ON DELETE SET NULL,
    is_consumed BOOLEAN NOT NULL DEFAULT false,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_oauth_codes_code ON public.oauth_authorization_codes(code);
CREATE INDEX IF NOT EXISTS idx_oauth_codes_org_user ON public.oauth_authorization_codes(organization_id, user_id);

-- 3. CREATE mfa_recovery_codes TABLE
CREATE TABLE IF NOT EXISTS public.mfa_recovery_codes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    code_hash TEXT NOT NULL,
    is_used BOOLEAN NOT NULL DEFAULT false,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_mfa_recovery_user ON public.mfa_recovery_codes(organization_id, user_id);

-- 4. CREATE account_lockouts TABLE FOR BRUTE-FORCE PROTECTION
CREATE TABLE IF NOT EXISTS public.account_lockouts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    user_email TEXT NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_account_lockout_org_user UNIQUE (organization_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_account_lockouts_org_user ON public.account_lockouts(organization_id, user_id);

-- 5. EXTEND security_alerts FOR TRIAGE WORKFLOW
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns 
        WHERE table_schema = 'public' AND table_name = 'security_alerts' AND column_name = 'status'
    ) THEN
        ALTER TABLE public.security_alerts 
            ADD COLUMN status TEXT NOT NULL DEFAULT 'new' 
            CHECK (status IN ('new', 'investigating', 'resolved', 'dismissed')),
            ADD COLUMN assigned_to UUID,
            ADD COLUMN resolution_notes TEXT;
    END IF;
END $$;

-- Update existing resolved alerts to status 'resolved'
UPDATE public.security_alerts SET status = 'resolved' WHERE is_resolved = true AND status = 'new';

-- 6. ENABLE ROW LEVEL SECURITY ON NEW TABLES
ALTER TABLE public.oauth_authorization_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mfa_recovery_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.account_lockouts ENABLE ROW LEVEL SECURITY;

-- 7. DEFINE RLS POLICIES FOR NEW TABLES
DROP POLICY IF EXISTS "oauth_codes_org_scoped" ON public.oauth_authorization_codes;
CREATE POLICY "oauth_codes_org_scoped" ON public.oauth_authorization_codes
    FOR ALL
    USING (
        organization_id IN (
            SELECT om.organization_id FROM public.organization_members om
            WHERE om.user_id = auth.uid()
        )
    )
    WITH CHECK (
        organization_id IN (
            SELECT om.organization_id FROM public.organization_members om
            WHERE om.user_id = auth.uid()
        )
    );

DROP POLICY IF EXISTS "mfa_recovery_codes_user_scoped" ON public.mfa_recovery_codes;
CREATE POLICY "mfa_recovery_codes_user_scoped" ON public.mfa_recovery_codes
    FOR ALL
    USING (user_id = auth.uid() OR organization_id IN (
        SELECT om.organization_id FROM public.organization_members om
        WHERE om.user_id = auth.uid() AND om.role IN ('owner', 'admin')
    ))
    WITH CHECK (user_id = auth.uid() OR organization_id IN (
        SELECT om.organization_id FROM public.organization_members om
        WHERE om.user_id = auth.uid() AND om.role IN ('owner', 'admin')
    ));

DROP POLICY IF EXISTS "account_lockouts_org_scoped" ON public.account_lockouts;
CREATE POLICY "account_lockouts_org_scoped" ON public.account_lockouts
    FOR ALL
    USING (
        organization_id IN (
            SELECT om.organization_id FROM public.organization_members om
            WHERE om.user_id = auth.uid()
        )
    )
    WITH CHECK (
        organization_id IN (
            SELECT om.organization_id FROM public.organization_members om
            WHERE om.user_id = auth.uid()
        )
    );

-- 8. GRANT PRIVILEGES TO APPLICATION ROLES (INCLUDING sentinel_api)
GRANT SELECT, INSERT, UPDATE, DELETE ON public.protected_apps TO sentinel_api, postgres, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.oauth_authorization_codes TO sentinel_api, postgres, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.mfa_recovery_codes TO sentinel_api, postgres, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.account_lockouts TO sentinel_api, postgres, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.security_alerts TO sentinel_api, postgres, authenticated;
