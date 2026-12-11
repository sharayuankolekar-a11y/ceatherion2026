-- ============================================================================
-- CERTISHIELD Migration 001: Initial Database Schema (13 Core Tables)
-- Target: Supabase PostgreSQL
-- Authority: Aligned with docs/BACKEND_DATABASE_CONTRACT.md
-- Note: Deliberate ON DELETE RESTRICT rules prevent cascading deletion of
--       certificate, signature, revocation, and ledger history.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;

-- 1. PROFILES
CREATE TABLE IF NOT EXISTS public.profiles (
    id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    role TEXT NOT NULL DEFAULT 'STUDENT'
        CHECK (role IN ('STUDENT', 'ISSUER', 'RECRUITER', 'SUPER_ADMIN')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. ORGANIZATIONS (Issuer identity is always organizations.id)
CREATE TABLE IF NOT EXISTS public.organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL CHECK (length(btrim(name)) > 0),
    status TEXT NOT NULL DEFAULT 'ACTIVE'
        CHECK (status IN ('ACTIVE', 'INACTIVE', 'SUSPENDED')),
    approval_status TEXT NOT NULL DEFAULT 'PENDING'
        CHECK (approval_status IN ('PENDING', 'APPROVED', 'REJECTED', 'SUSPENDED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. ORGANIZATION MEMBERS (Authorizes profile_id to act on behalf of organization_id)
CREATE TABLE IF NOT EXISTS public.organization_members (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL
        REFERENCES public.organizations(id) ON DELETE RESTRICT,
    profile_id UUID NOT NULL
        REFERENCES public.profiles(id) ON DELETE RESTRICT,
    status TEXT NOT NULL DEFAULT 'PENDING'
        CHECK (status IN ('ACTIVE', 'PENDING', 'REVOKED')),
    role TEXT NOT NULL DEFAULT 'ISSUER'
        CHECK (role IN ('OWNER', 'ADMIN', 'ISSUER')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. ISSUER KEYS (Public keys only; never store private keys)
CREATE TABLE IF NOT EXISTS public.issuer_keys (
    id TEXT PRIMARY KEY CHECK (id ~ '^[a-zA-Z0-9_-]{1,100}$'),
    issuer_id UUID NOT NULL
        REFERENCES public.organizations(id) ON DELETE RESTRICT,
    created_by UUID NOT NULL
        REFERENCES public.profiles(id) ON DELETE RESTRICT,
    public_key TEXT NOT NULL
        CHECK (length(btrim(public_key)) > 0 AND public_key !~* 'PRIVATE[[:space:]]+KEY'),
    algorithm TEXT NOT NULL DEFAULT 'Ed25519'
        CHECK (algorithm IN ('Ed25519')),
    status TEXT NOT NULL DEFAULT 'ACTIVE'
        CHECK (status IN ('ACTIVE', 'REVOKED', 'DISABLED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL
);

-- 5. CERTIFICATES
CREATE TABLE IF NOT EXISTS public.certificates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID NOT NULL
        REFERENCES public.profiles(id) ON DELETE RESTRICT,
    issuer_id UUID NULL
        REFERENCES public.organizations(id) ON DELETE RESTRICT,
    created_by UUID NULL
        REFERENCES public.profiles(id) ON DELETE RESTRICT,
    storage_key TEXT NOT NULL UNIQUE
        CHECK (storage_key ~ '^[0-9a-fA-F-]+\.pdf$'),
    sha256 CHAR(64) NOT NULL
        CHECK (sha256 ~ '^[a-f0-9]{64}$'),
    signature TEXT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE'
        CHECK (status IN ('ACTIVE', 'REVOKED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(metadata) = 'object')
);

-- 6. CERTIFICATE HASHES
CREATE TABLE IF NOT EXISTS public.certificate_hashes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    certificate_id UUID NOT NULL
        REFERENCES public.certificates(id) ON DELETE RESTRICT,
    sha256 CHAR(64) NOT NULL
        CHECK (sha256 ~ '^[a-f0-9]{64}$'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7. DOCUMENT CONTENT FINGERPRINTS (Normalized-text hashes only; never raw document text)
CREATE TABLE IF NOT EXISTS public.document_content_fingerprints (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    certificate_id UUID NOT NULL
        REFERENCES public.certificates(id) ON DELETE RESTRICT,
    text_fingerprint CHAR(64) NOT NULL
        CHECK (text_fingerprint ~ '^[a-f0-9]{64}$'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 8. SIGNATURE RECORDS
CREATE TABLE IF NOT EXISTS public.signature_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    certificate_id UUID NOT NULL
        REFERENCES public.certificates(id) ON DELETE RESTRICT,
    issuer_key_id TEXT NOT NULL
        REFERENCES public.issuer_keys(id) ON DELETE RESTRICT,
    signature TEXT NOT NULL CHECK (length(btrim(signature)) > 0),
    signed_payload JSONB NOT NULL CHECK (jsonb_typeof(signed_payload) = 'object'),
    signed_payload_hash CHAR(64) NOT NULL
        CHECK (signed_payload_hash ~ '^[a-f0-9]{64}$'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 9. CERTIFICATE SHARES
CREATE TABLE IF NOT EXISTS public.certificate_shares (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    certificate_id UUID NOT NULL
        REFERENCES public.certificates(id) ON DELETE RESTRICT,
    owner_id UUID NOT NULL
        REFERENCES public.profiles(id) ON DELETE RESTRICT,
    shared_with UUID NOT NULL
        REFERENCES public.profiles(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    CONSTRAINT chk_certificate_shares_expiry CHECK (expires_at > created_at),
    CONSTRAINT chk_certificate_shares_distinct_users CHECK (owner_id <> shared_with)
);

-- 10. VERIFICATION RECORDS
CREATE TABLE IF NOT EXISTS public.verification_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    certificate_id UUID NULL
        REFERENCES public.certificates(id) ON DELETE SET NULL,
    actor_id UUID NULL
        REFERENCES public.profiles(id) ON DELETE SET NULL,
    result JSONB NOT NULL CHECK (jsonb_typeof(result) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 11. BLOCKCHAIN RECORDS (Each row is both the ledger block and its transaction record)
CREATE TABLE IF NOT EXISTS public.blockchain_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    block_index BIGINT NOT NULL CHECK (block_index >= 0),
    transaction_id TEXT NOT NULL CHECK (length(btrim(transaction_id)) > 0),
    certificate_id UUID NULL
        REFERENCES public.certificates(id) ON DELETE RESTRICT,
    fingerprint CHAR(64) NOT NULL
        CHECK (fingerprint ~ '^[a-f0-9]{64}$'),
    issuer_id UUID NULL
        REFERENCES public.organizations(id) ON DELETE RESTRICT,
    event_type TEXT NOT NULL
        CHECK (event_type IN (
            'GENESIS',
            'CERTIFICATE_REGISTERED',
            'CERTIFICATE_VERIFIED',
            'SIGNATURE_VERIFIED',
            'CERTIFICATE_REVOKED',
            'CERTIFICATE_REISSUED'
        )),
    timestamp TIMESTAMPTZ NOT NULL,
    previous_hash CHAR(64) NOT NULL
        CHECK (previous_hash ~ '^[a-f0-9]{64}$'),
    block_hash CHAR(64) NOT NULL
        CHECK (block_hash ~ '^[a-f0-9]{64}$')
);

-- 12. CERTIFICATE REVOCATIONS
CREATE TABLE IF NOT EXISTS public.certificate_revocations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    certificate_id UUID NOT NULL
        REFERENCES public.certificates(id) ON DELETE RESTRICT,
    issuer_id UUID NOT NULL
        REFERENCES public.organizations(id) ON DELETE RESTRICT,
    reason TEXT NULL,
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by UUID NOT NULL
        REFERENCES public.profiles(id) ON DELETE RESTRICT
);

-- 13. AUDIT LOGS (Append-only security event log)
CREATE TABLE IF NOT EXISTS public.audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_id UUID NULL
        REFERENCES public.profiles(id) ON DELETE SET NULL,
    action TEXT NOT NULL CHECK (length(btrim(action)) > 0),
    target_id TEXT NULL,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    outcome TEXT NOT NULL CHECK (outcome IN ('SUCCESS', 'FAILURE')),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(metadata) = 'object')
);
