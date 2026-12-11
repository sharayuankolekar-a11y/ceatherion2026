-- ============================================================================
-- CERTISHIELD Migration 002: Indexes and Integrity Constraints
-- Target: Supabase PostgreSQL
-- Authority: Aligned with docs/BACKEND_DATABASE_CONTRACT.md
-- ============================================================================

-- Organization membership lookup & duplicate active membership prevention
CREATE INDEX IF NOT EXISTS idx_organization_members_profile_status
    ON public.organization_members (profile_id, status, organization_id);

CREATE INDEX IF NOT EXISTS idx_organization_members_org_role
    ON public.organization_members (organization_id, role, status);

CREATE UNIQUE INDEX IF NOT EXISTS uq_organization_members_active_pair
    ON public.organization_members (organization_id, profile_id)
    WHERE status = 'ACTIVE';

-- Issuer keys lookup & revocation state checks
CREATE INDEX IF NOT EXISTS idx_issuer_keys_issuer_status
    ON public.issuer_keys (issuer_id, status, created_at DESC);

ALTER TABLE public.issuer_keys
    DROP CONSTRAINT IF EXISTS chk_issuer_keys_revoked_at_consistency;
ALTER TABLE public.issuer_keys
    ADD CONSTRAINT chk_issuer_keys_revoked_at_consistency
    CHECK (
        (status = 'ACTIVE' AND revoked_at IS NULL)
        OR (status IN ('REVOKED', 'DISABLED'))
    );

-- Certificates lookup & SHA-256 uniqueness
CREATE INDEX IF NOT EXISTS idx_certificates_owner_created_at
    ON public.certificates (owner_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_certificates_issuer_created_at
    ON public.certificates (issuer_id, created_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS uq_certificates_sha256
    ON public.certificates (sha256);

-- Certificate hashes
CREATE UNIQUE INDEX IF NOT EXISTS uq_certificate_hashes_sha256
    ON public.certificate_hashes (sha256);

CREATE INDEX IF NOT EXISTS idx_certificate_hashes_certificate_id
    ON public.certificate_hashes (certificate_id);

-- Document content fingerprints (unique normalized-text hash per certificate)
CREATE UNIQUE INDEX IF NOT EXISTS uq_document_content_fingerprints_pair
    ON public.document_content_fingerprints (text_fingerprint, certificate_id);

-- Signature records lookup
CREATE INDEX IF NOT EXISTS idx_signature_records_cert_key_created
    ON public.signature_records (certificate_id, issuer_key_id, created_at DESC);

-- Certificate shares (active lookup + unique active pair)
CREATE INDEX IF NOT EXISTS idx_certificate_shares_active_lookup
    ON public.certificate_shares (shared_with, certificate_id, revoked_at, expires_at);

CREATE INDEX IF NOT EXISTS idx_certificate_shares_owner_lookup
    ON public.certificate_shares (certificate_id, owner_id, created_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS uq_certificate_shares_one_active_pair
    ON public.certificate_shares (certificate_id, shared_with)
    WHERE revoked_at IS NULL;

-- Verification records
CREATE INDEX IF NOT EXISTS idx_verification_records_cert_created
    ON public.verification_records (certificate_id, created_at DESC);

-- Blockchain ledger records: uniqueness, history, and genesis/transaction invariants
CREATE UNIQUE INDEX IF NOT EXISTS uq_blockchain_records_block_index
    ON public.blockchain_records (block_index);

CREATE UNIQUE INDEX IF NOT EXISTS uq_blockchain_records_transaction_id
    ON public.blockchain_records (transaction_id);

CREATE INDEX IF NOT EXISTS idx_blockchain_records_cert_block_index
    ON public.blockchain_records (certificate_id, block_index);

ALTER TABLE public.blockchain_records
    DROP CONSTRAINT IF EXISTS chk_blockchain_records_genesis_and_refs;
ALTER TABLE public.blockchain_records
    ADD CONSTRAINT chk_blockchain_records_genesis_and_refs
    CHECK (
        (
            event_type = 'GENESIS'
            AND block_index = 0
            AND id = '00000000-0000-0000-0000-000000000000'::uuid
            AND transaction_id = 'GENESIS'
            AND certificate_id IS NULL
            AND issuer_id IS NULL
            AND fingerprint = repeat('0', 64)
            AND previous_hash = repeat('0', 64)
        )
        OR
        (
            event_type <> 'GENESIS'
            AND block_index > 0
            AND transaction_id <> 'GENESIS'
            AND certificate_id IS NOT NULL
            AND (
                event_type IN ('CERTIFICATE_REGISTERED', 'CERTIFICATE_VERIFIED')
                OR issuer_id IS NOT NULL
            )
        )
    );

-- Certificate revocations
CREATE INDEX IF NOT EXISTS idx_certificate_revocations_cert_revoked_at
    ON public.certificate_revocations (certificate_id, revoked_at DESC);

-- Audit logs
CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp_actor
    ON public.audit_logs (timestamp DESC, actor_id);
