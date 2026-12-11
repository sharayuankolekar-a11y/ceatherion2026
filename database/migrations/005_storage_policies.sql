-- ============================================================================
-- CERTISHIELD Migration 005: Private Supabase Storage Bucket & Policies
-- Bucket: certificates-private
-- Security Model:
--   - Private bucket only (public = false).
--   - PDF files only (application/pdf), max 10 MB.
--   - Opaque server-generated UUID .pdf object keys stored in certificates.storage_key.
--   - Backend (service_role) handles uploads/deletions after PDF validation & SHA-256 hashing.
--   - Authenticated reads mirror certificate ownership & active sharing checks.
-- ============================================================================

INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
    'certificates-private',
    'certificates-private',
    false,
    10485760, -- 10 MB
    ARRAY['application/pdf']
)
ON CONFLICT (id) DO UPDATE SET
    public = EXCLUDED.public,
    file_size_limit = EXCLUDED.file_size_limit,
    allowed_mime_types = EXCLUDED.allowed_mime_types;

-- Verify RLS is enabled on storage.objects without altering table ownership/settings
DO $$
DECLARE
    v_rls_enabled BOOLEAN;
BEGIN
    SELECT c.relrowsecurity
    INTO v_rls_enabled
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'storage'
      AND c.relname = 'objects'
      AND c.relkind = 'r';

    IF v_rls_enabled IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'storage.objects must have Row Level Security enabled in Supabase Storage';
    END IF;
END $$;

-- Authorized read policy: mirrors certificate ownership, active approved issuer membership,
-- active unrevoked unexpired recruiter share, or SUPER_ADMIN.
DROP POLICY IF EXISTS certificates_private_select_authorized ON storage.objects;
CREATE POLICY certificates_private_select_authorized
    ON storage.objects FOR SELECT
    TO authenticated
    USING (
        bucket_id = 'certificates-private'
        AND name ~ '^[0-9a-fA-F-]+\.pdf$'
        AND EXISTS (
            SELECT 1
            FROM public.certificates c
            WHERE c.storage_key = storage.objects.name
              AND public.can_read_certificate(c.id)
        )
    );

-- Deliberately omit INSERT, UPDATE, and DELETE policies for anon/authenticated on
-- bucket_id = 'certificates-private' so clients cannot upload unvalidated files,
-- overwrite existing UUID objects, or bypass backend PDF/hash/audit controls.
