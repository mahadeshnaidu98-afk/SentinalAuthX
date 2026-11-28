-- ============================================================================
-- SentinelAuth X — Phase 2 Incremental Migration
-- Module: Device Intelligence & Security Alerts
-- File: supabase/migrations/20261125000000_phase2_devices_and_alerts.sql
-- ============================================================================

-- 1. TRUSTED DEVICES TABLE
CREATE TABLE IF NOT EXISTS public.trusted_devices (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    user_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    device_name TEXT NOT NULL,
    browser TEXT NOT NULL,
    os TEXT NOT NULL,
    ip_address TEXT,
    is_trusted BOOLEAN NOT NULL DEFAULT true,
    last_used_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_trusted_devices_org_user_dev UNIQUE (organization_id, user_id, device_id)
);

-- 2. SECURITY ALERTS TABLE
CREATE TABLE IF NOT EXISTS public.security_alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    login_event_id UUID REFERENCES public.login_events(id) ON DELETE CASCADE,
    user_email TEXT NOT NULL,
    alert_type TEXT NOT NULL CHECK (alert_type IN ('CRITICAL_RISK', 'IMPOSSIBLE_TRAVEL', 'SUSPICIOUS_LOCATION', 'NEW_DEVICE', 'BRUTE_FORCE', 'POLICY_VIOLATION')),
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    is_resolved BOOLEAN NOT NULL DEFAULT false,
    resolved_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,
    resolved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 3. INDEXES
CREATE INDEX IF NOT EXISTS idx_trusted_devices_org ON public.trusted_devices(organization_id);
CREATE INDEX IF NOT EXISTS idx_trusted_devices_user ON public.trusted_devices(user_id);
CREATE INDEX IF NOT EXISTS idx_trusted_devices_lookup ON public.trusted_devices(organization_id, user_id, device_id);

CREATE INDEX IF NOT EXISTS idx_security_alerts_org ON public.security_alerts(organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_alerts_unresolved ON public.security_alerts(organization_id, is_resolved) WHERE NOT is_resolved;

-- 4. ROW LEVEL SECURITY
ALTER TABLE public.trusted_devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_alerts ENABLE ROW LEVEL SECURITY;

-- 5. RLS POLICIES FOR TRUSTED DEVICES
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'trusted_devices' AND policyname = 'trusted_devices_tenant_select') THEN
        CREATE POLICY trusted_devices_tenant_select ON public.trusted_devices
            FOR SELECT TO authenticated
            USING (
                organization_id IN (
                    SELECT om.organization_id FROM public.organization_members om WHERE om.user_id = auth.uid()
                )
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'trusted_devices' AND policyname = 'trusted_devices_tenant_modify') THEN
        CREATE POLICY trusted_devices_tenant_modify ON public.trusted_devices
            FOR ALL TO authenticated
            USING (
                organization_id IN (
                    SELECT om.organization_id FROM public.organization_members om WHERE om.user_id = auth.uid()
                )
            )
            WITH CHECK (
                organization_id IN (
                    SELECT om.organization_id FROM public.organization_members om WHERE om.user_id = auth.uid()
                )
            );
    END IF;

    -- Security Alerts Policies
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'security_alerts' AND policyname = 'security_alerts_tenant_select') THEN
        CREATE POLICY security_alerts_tenant_select ON public.security_alerts
            FOR SELECT TO authenticated
            USING (
                organization_id IN (
                    SELECT om.organization_id FROM public.organization_members om WHERE om.user_id = auth.uid()
                )
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'security_alerts' AND policyname = 'security_alerts_tenant_modify') THEN
        CREATE POLICY security_alerts_tenant_modify ON public.security_alerts
            FOR ALL TO authenticated
            USING (
                organization_id IN (
                    SELECT om.organization_id FROM public.organization_members om WHERE om.user_id = auth.uid()
                )
            )
            WITH CHECK (
                organization_id IN (
                    SELECT om.organization_id FROM public.organization_members om WHERE om.user_id = auth.uid()
                )
            );
    END IF;
END $$;
