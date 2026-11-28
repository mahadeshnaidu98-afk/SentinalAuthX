-- Migration: 20261125010000_phase2_5_active_gate_and_challenges.sql
-- Description: Phase 2.5 Active Gatekeeper, Step-Up Challenges, and Sentinel Grants
-- Safe, incremental, non-destructive migration.

-- 1. Table: public.auth_challenges
CREATE TABLE IF NOT EXISTS public.auth_challenges (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    login_event_id UUID REFERENCES public.login_events(id) ON DELETE SET NULL,
    challenge_type VARCHAR(40) NOT NULL DEFAULT 'TOTP',
    secret VARCHAR(128) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    is_verified BOOLEAN NOT NULL DEFAULT FALSE,
    is_consumed BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now())
);

CREATE INDEX IF NOT EXISTS idx_auth_challenges_user ON public.auth_challenges(user_id);
CREATE INDEX IF NOT EXISTS idx_auth_challenges_org ON public.auth_challenges(organization_id);
CREATE INDEX IF NOT EXISTS idx_auth_challenges_event ON public.auth_challenges(login_event_id);

ALTER TABLE public.auth_challenges ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'auth_challenges' AND policyname = 'Tenant members can view own organization auth challenges'
    ) THEN
        CREATE POLICY "Tenant members can view own organization auth challenges"
            ON public.auth_challenges FOR SELECT TO authenticated
            USING (
                organization_id IN (
                    SELECT om.organization_id FROM public.organization_members om WHERE om.user_id = auth.uid()
                )
            );
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'auth_challenges' AND policyname = 'Tenant members can insert own organization auth challenges'
    ) THEN
        CREATE POLICY "Tenant members can insert own organization auth challenges"
            ON public.auth_challenges FOR INSERT TO authenticated
            WITH CHECK (
                organization_id IN (
                    SELECT om.organization_id FROM public.organization_members om WHERE om.user_id = auth.uid()
                )
            );
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'auth_challenges' AND policyname = 'Tenant members can update own organization auth challenges'
    ) THEN
        CREATE POLICY "Tenant members can update own organization auth challenges"
            ON public.auth_challenges FOR UPDATE TO authenticated
            USING (
                organization_id IN (
                    SELECT om.organization_id FROM public.organization_members om WHERE om.user_id = auth.uid()
                )
            );
    END IF;
END $$;

-- 2. Table: public.sentinel_grants
CREATE TABLE IF NOT EXISTS public.sentinel_grants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    login_event_id UUID REFERENCES public.login_events(id) ON DELETE SET NULL,
    session_binding VARCHAR(64) NOT NULL,
    risk_score INTEGER NOT NULL,
    recommended_action VARCHAR(30) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'APPROVED',
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now())
);

CREATE INDEX IF NOT EXISTS idx_sentinel_grants_user ON public.sentinel_grants(user_id);
CREATE INDEX IF NOT EXISTS idx_sentinel_grants_org ON public.sentinel_grants(organization_id);
CREATE INDEX IF NOT EXISTS idx_sentinel_grants_binding ON public.sentinel_grants(session_binding);

ALTER TABLE public.sentinel_grants ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'sentinel_grants' AND policyname = 'Tenant members can view own organization grants'
    ) THEN
        CREATE POLICY "Tenant members can view own organization grants"
            ON public.sentinel_grants FOR SELECT TO authenticated
            USING (
                organization_id IN (
                    SELECT om.organization_id FROM public.organization_members om WHERE om.user_id = auth.uid()
                )
            );
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'sentinel_grants' AND policyname = 'Tenant members can insert own organization grants'
    ) THEN
        CREATE POLICY "Tenant members can insert own organization grants"
            ON public.sentinel_grants FOR INSERT TO authenticated
            WITH CHECK (
                organization_id IN (
                    SELECT om.organization_id FROM public.organization_members om WHERE om.user_id = auth.uid()
                )
            );
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'sentinel_grants' AND policyname = 'Tenant members can update own organization grants'
    ) THEN
        CREATE POLICY "Tenant members can update own organization grants"
            ON public.sentinel_grants FOR UPDATE TO authenticated
            USING (
                organization_id IN (
                    SELECT om.organization_id FROM public.organization_members om WHERE om.user_id = auth.uid()
                )
            );
    END IF;
END $$;
