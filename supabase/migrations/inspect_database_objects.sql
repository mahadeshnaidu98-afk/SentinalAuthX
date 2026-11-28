-- SentinelAuth X — Read-Only Database Objects Inspection Script
-- File: supabase/migrations/inspect_database_objects.sql
-- Target Project: hoptfiesjrpujeizmwdw
--
-- Purpose:
-- Inspect the current state of public schema tables, functions, triggers, and policies.
-- Run this in Supabase SQL Editor before or after migration runs to diagnose any partial objects.

-- 1. Base Tables in 'public' Schema
SELECT 
    table_schema,
    table_name,
    table_type
FROM information_schema.tables
WHERE table_schema = 'public'
ORDER BY table_name;

-- 2. User-Defined Functions in 'public' Schema
SELECT 
    n.nspname AS schema_name,
    p.proname AS function_name,
    pg_get_function_identity_arguments(p.oid) AS argument_types,
    p.prosecdef AS is_security_definer,
    p.proconfig AS search_path,
    l.lanname AS language
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
JOIN pg_language l ON l.oid = p.prolang
WHERE n.nspname = 'public'
ORDER BY p.proname;

-- 3. Triggers in 'public' Schema
SELECT 
    trigger_schema,
    event_object_table AS table_name,
    trigger_name,
    event_manipulation AS event_type,
    action_timing AS timing,
    action_orientation AS orientation,
    action_statement
FROM information_schema.triggers
WHERE trigger_schema = 'public'
ORDER BY event_object_table, trigger_name;

-- 4. Event Triggers (Database-wide, e.g. ensure_rls)
SELECT 
    evtname AS event_trigger_name,
    evtevent AS event,
    evtenabled AS enabled_status,
    evtfoid::regproc AS function_name
FROM pg_event_trigger
ORDER BY evtname;

-- 5. Row Level Security Policies in 'public' Schema
SELECT 
    schemaname,
    tablename,
    policyname,
    permissive,
    roles,
    cmd AS command,
    qual AS using_expression,
    with_check AS with_check_expression
FROM pg_policies
WHERE schemaname = 'public'
ORDER BY tablename, policyname;

-- 6. Constraints in 'public' Schema
SELECT 
    conrelid::regclass AS table_name,
    conname AS constraint_name,
    contype AS constraint_type,
    pg_get_constraintdef(c.oid) AS definition
FROM pg_constraint c
WHERE connamespace = 'public'::regnamespace
ORDER BY conrelid::regclass::text, conname;

-- 7. Views in 'public' Schema
SELECT 
    table_schema,
    table_name,
    view_definition
FROM information_schema.views
WHERE table_schema = 'public'
ORDER BY table_name;

-- 8. User-Defined Types / Enums in 'public' Schema
SELECT 
    t.typname AS type_name,
    t.typtype AS type_category,
    e.enumlabel AS enum_value
FROM pg_type t
JOIN pg_namespace n ON n.oid = t.typnamespace
LEFT JOIN pg_enum e ON t.oid = e.enumtypid
WHERE n.nspname = 'public'
  AND t.typtype IN ('e', 'c')
ORDER BY t.typname, e.enumsortorder;

-- 9. Sequences in 'public' Schema
SELECT 
    sequence_schema,
    sequence_name,
    data_type
FROM information_schema.sequences
WHERE sequence_schema = 'public'
ORDER BY sequence_name;

