-- SentinelAuth X — Aegis-Inspired Telemetry & Suspicious-Login Schema Enhancements
-- Migration: 20261029010000_aegis_telemetry_and_events.sql
-- Description:
--   Enhances public.login_events and public.risk_assessments to support
--   Aegis-inspired telemetry, including:
--     1. Making organization_id nullable in login_events for unassigned/pre-tenant login telemetry.
--     2. Adding user_email to login_events for failed-login tracking (where user_id is unknown/unresolvable).
--     3. Adding explicit latitude and longitude to login_events for high-precision Haversine distance & impossible-travel calculations.
--     4. Adding is_simulated flag to explicitly distinguish demo/simulated events from real authentication events.
--     5. Adding performance indexes for time-window velocity and impossible-travel historical queries.
--
-- Notice:
--   This migration is PREPARED for review. DO NOT apply to production without explicit administrator authorization.

-- 1. Modify login_events table columns
DO $$
BEGIN
    -- Allow organization_id to be NULL for pre-tenant or global login attempts
    ALTER TABLE public.login_events ALTER COLUMN organization_id DROP NOT NULL;

    -- Add user_email column if not present
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns 
        WHERE table_schema = 'public' AND table_name = 'login_events' AND column_name = 'user_email'
    ) THEN
        ALTER TABLE public.login_events ADD COLUMN user_email TEXT;
    END IF;

    -- Add latitude column if not present
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns 
        WHERE table_schema = 'public' AND table_name = 'login_events' AND column_name = 'latitude'
    ) THEN
        ALTER TABLE public.login_events ADD COLUMN latitude NUMERIC(9, 6);
    END IF;

    -- Add longitude column if not present
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns 
        WHERE table_schema = 'public' AND table_name = 'login_events' AND column_name = 'longitude'
    ) THEN
        ALTER TABLE public.login_events ADD COLUMN longitude NUMERIC(9, 6);
    END IF;

    -- Add country_code column if not present
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns 
        WHERE table_schema = 'public' AND table_name = 'login_events' AND column_name = 'country_code'
    ) THEN
        ALTER TABLE public.login_events ADD COLUMN country_code TEXT;
    END IF;

    -- Add city column if not present
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns 
        WHERE table_schema = 'public' AND table_name = 'login_events' AND column_name = 'city'
    ) THEN
        ALTER TABLE public.login_events ADD COLUMN city TEXT;
    END IF;

    -- Add is_simulated boolean flag to label synthetic test fixtures
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns 
        WHERE table_schema = 'public' AND table_name = 'login_events' AND column_name = 'is_simulated'
    ) THEN
        ALTER TABLE public.login_events ADD COLUMN is_simulated BOOLEAN NOT NULL DEFAULT false;
    END IF;

    -- Allow organization_id in risk_assessments to be NULL as well
    ALTER TABLE public.risk_assessments ALTER COLUMN organization_id DROP NOT NULL;

    -- Add is_simulated flag to risk_assessments
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns 
        WHERE table_schema = 'public' AND table_name = 'risk_assessments' AND column_name = 'is_simulated'
    ) THEN
        ALTER TABLE public.risk_assessments ADD COLUMN is_simulated BOOLEAN NOT NULL DEFAULT false;
    END IF;
END $$;

-- 2. Indexes for efficient Aegis-style risk detection queries
CREATE INDEX IF NOT EXISTS idx_login_events_email_time 
    ON public.login_events(user_email, timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_login_events_user_time 
    ON public.login_events(user_id, timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_login_events_ip_time 
    ON public.login_events(ip_address, timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_login_events_simulated 
    ON public.login_events(is_simulated);

-- 3. Row-Level Security update for user telemetry
-- Authenticated users can view their own login events; Admins/Analysts can view tenant events
DROP POLICY IF EXISTS "login_events_select_own_or_org" ON public.login_events;
CREATE POLICY "login_events_select_own_or_org" ON public.login_events
    FOR SELECT TO authenticated
    USING (
        user_id = auth.uid()
        OR (
            organization_id IS NOT NULL 
            AND public.is_org_member(organization_id)
        )
    );

