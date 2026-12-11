-- ============================================================================
-- CERTISHIELD Migration 007: Share Privacy Redaction Settings
-- Target: Supabase PostgreSQL
-- ============================================================================

ALTER TABLE public.certificate_shares
    ADD COLUMN IF NOT EXISTS privacy_settings JSONB NOT NULL
    DEFAULT '{"showFullName":true,"showIssuingOrganization":true,"showDegreeTitle":true,"showExactCgpa":true,"showHomeAddress":false,"showPhoneNumber":false}'::jsonb
    CHECK (jsonb_typeof(privacy_settings) = 'object');
