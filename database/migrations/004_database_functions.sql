-- ============================================================================
-- CERTISHIELD Migration 004: Atomic Database Functions & Ledger RPC
-- Target: Supabase PostgreSQL
-- Authority: Reconciled from docs/supabase-integration/2026-12-backend-functions.sql,
--            docs/BACKEND_DATABASE_CONTRACT.md, and server/src/services/blockchain/ledger.ts
-- ============================================================================

-- 1. Deterministic canonical JSONB serializer
-- Matches server/src/services/blockchain/ledger.ts canonicalLedgerSerialization()
-- Uses COLLATE "C" so object key sort order matches JavaScript UTF-16 code-unit order.
CREATE OR REPLACE FUNCTION public.certishield_canonical_jsonb(p_value JSONB)
RETURNS TEXT
LANGUAGE plpgsql
IMMUTABLE
STRICT
SET search_path = public, pg_temp
AS $$
DECLARE
    v_result TEXT;
BEGIN
    CASE jsonb_typeof(p_value)
        WHEN 'object' THEN
            SELECT '{' || COALESCE(
                string_agg(
                    to_json(key)::text || ':' || public.certishield_canonical_jsonb(value),
                    ',' ORDER BY key COLLATE "C"
                ),
                ''
            ) || '}'
            INTO v_result
            FROM jsonb_each(p_value);
            RETURN v_result;

        WHEN 'array' THEN
            SELECT '[' || COALESCE(
                string_agg(
                    public.certishield_canonical_jsonb(value),
                    ',' ORDER BY ordinal
                ),
                ''
            ) || ']'
            INTO v_result
            FROM jsonb_array_elements(p_value) WITH ORDINALITY AS item(value, ordinal);
            RETURN v_result;

        ELSE
            RETURN p_value::text;
    END CASE;
END;
$$;

REVOKE ALL ON FUNCTION public.certishield_canonical_jsonb(JSONB) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.certishield_canonical_jsonb(JSONB) TO service_role;

-- 2. Atomic ledger block append RPC
-- Acquires transaction-scoped advisory lock, validates genesis/head sequence & previous hash,
-- verifies canonical SHA-256 block hash, and inserts atomically.
CREATE OR REPLACE FUNCTION public.append_ledger_block(p_block JSONB)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
    v_head public.blockchain_records%ROWTYPE;
    v_id UUID;
    v_index BIGINT;
    v_transaction_id TEXT;
    v_certificate_id UUID;
    v_issuer_id UUID;
    v_fingerprint TEXT;
    v_event_type TEXT;
    v_timestamp_text TEXT;
    v_timestamp TIMESTAMPTZ;
    v_previous TEXT;
    v_hash TEXT;
    v_payload JSONB;
    v_computed_hash TEXT;
BEGIN
    IF p_block IS NULL OR jsonb_typeof(p_block) <> 'object' THEN
        RAISE EXCEPTION 'p_block must be a JSON object';
    END IF;

    v_id := NULLIF(p_block->>'id', '')::uuid;
    v_index := (p_block->>'block_index')::bigint;
    v_transaction_id := NULLIF(btrim(p_block->>'transaction_id'), '');
    v_certificate_id := NULLIF(p_block->>'certificate_id', '')::uuid;
    v_issuer_id := NULLIF(p_block->>'issuer_id', '')::uuid;
    v_fingerprint := p_block->>'fingerprint';
    v_event_type := p_block->>'event_type';
    v_timestamp_text := NULLIF(btrim(p_block->>'timestamp'), '');
    v_previous := p_block->>'previous_hash';
    v_hash := p_block->>'block_hash';

    IF v_id IS NULL OR v_index IS NULL OR v_transaction_id IS NULL
       OR v_fingerprint IS NULL OR v_event_type IS NULL
       OR v_timestamp_text IS NULL OR v_previous IS NULL OR v_hash IS NULL THEN
        RAISE EXCEPTION 'Missing required ledger block fields';
    END IF;

    v_timestamp := v_timestamp_text::timestamptz;

    IF v_index < 0 THEN
        RAISE EXCEPTION 'block_index must be non-negative';
    END IF;

    IF v_fingerprint !~ '^[a-f0-9]{64}$'
       OR v_previous !~ '^[a-f0-9]{64}$'
       OR v_hash !~ '^[a-f0-9]{64}$' THEN
        RAISE EXCEPTION 'Invalid SHA-256 hex digest format in ledger block';
    END IF;

    -- Serialize concurrent ledger appends across processes/connections
    PERFORM pg_advisory_xact_lock(hashtextextended('certishield-ledger', 0));

    SELECT *
    INTO v_head
    FROM public.blockchain_records
    ORDER BY block_index DESC
    LIMIT 1
    FOR UPDATE;

    IF NOT FOUND THEN
        -- Empty ledger accepts only the fixed Genesis block
        IF v_index <> 0
           OR v_transaction_id <> 'GENESIS'
           OR v_id <> '00000000-0000-0000-0000-000000000000'::uuid
           OR v_certificate_id IS NOT NULL
           OR v_issuer_id IS NOT NULL
           OR v_event_type <> 'GENESIS'
           OR v_fingerprint <> repeat('0', 64)
           OR v_previous <> repeat('0', 64) THEN
            RAISE EXCEPTION 'invalid ledger genesis block';
        END IF;
    ELSE
        -- Subsequent blocks must strictly extend the current chain head
        IF v_index <> v_head.block_index + 1 OR v_previous <> v_head.block_hash THEN
            RAISE EXCEPTION 'ledger head changed: expected block_index % and previous_hash %',
                v_head.block_index + 1, v_head.block_hash;
        END IF;

        IF v_event_type = 'GENESIS'
           OR v_transaction_id = 'GENESIS'
           OR v_certificate_id IS NULL THEN
            RAISE EXCEPTION 'invalid ledger transaction block';
        END IF;

        IF v_event_type NOT IN (
            'CERTIFICATE_REGISTERED',
            'CERTIFICATE_VERIFIED',
            'SIGNATURE_VERIFIED',
            'CERTIFICATE_REVOKED',
            'CERTIFICATE_REISSUED'
        ) THEN
            RAISE EXCEPTION 'unsupported ledger event_type: %', v_event_type;
        END IF;

        IF v_event_type IN ('SIGNATURE_VERIFIED', 'CERTIFICATE_REVOKED', 'CERTIFICATE_REISSUED')
           AND v_issuer_id IS NULL THEN
            RAISE EXCEPTION 'issuer_id is required for event_type %', v_event_type;
        END IF;
    END IF;

    -- Reconstruct canonical payload matching backend blockPayload()
    -- Normalize issuerRef from v_issuer_id so NULL -> JSON null and UUID -> lowercase canonical text
    v_payload := jsonb_build_object(
        'index', v_index,
        'blockId', lower(v_id::text),
        'transactionId', v_transaction_id,
        'certificateId', COALESCE(lower(v_certificate_id::text), 'GENESIS'),
        'certificateRef', COALESCE(lower(v_certificate_id::text), 'GENESIS'),
        'fingerprint', v_fingerprint,
        'issuerRef', CASE
            WHEN v_issuer_id IS NULL THEN 'null'::jsonb
            ELSE to_jsonb(lower(v_issuer_id::text))
        END,
        'eventType', v_event_type,
        'timestamp', v_timestamp_text,
        'previousHash', v_previous
    );

    v_computed_hash := encode(
        extensions.digest(convert_to(public.certishield_canonical_jsonb(v_payload), 'UTF8'), 'sha256'),
        'hex'
    );

    IF v_computed_hash <> v_hash THEN
        RAISE EXCEPTION 'ledger block hash mismatch: computed %, received %', v_computed_hash, v_hash;
    END IF;

    INSERT INTO public.blockchain_records (
        id,
        block_index,
        transaction_id,
        certificate_id,
        fingerprint,
        issuer_id,
        event_type,
        timestamp,
        previous_hash,
        block_hash
    ) VALUES (
        v_id,
        v_index,
        v_transaction_id,
        v_certificate_id,
        v_fingerprint,
        v_issuer_id,
        v_event_type,
        v_timestamp,
        v_previous,
        v_hash
    );
END;
$$;

REVOKE ALL ON FUNCTION public.append_ledger_block(JSONB) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.append_ledger_block(JSONB) TO service_role;

-- 3. Atomic certificate sharing RPC
-- Revokes any existing active share for (certificate, recruiter) and inserts the new bounded grant.
CREATE OR REPLACE FUNCTION public.grant_certificate_share(
    p_id UUID,
    p_certificate_id UUID,
    p_owner_id UUID,
    p_shared_with UUID,
    p_expires_at TIMESTAMPTZ
)
RETURNS SETOF public.certificate_shares
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF p_id IS NULL OR p_certificate_id IS NULL OR p_owner_id IS NULL
       OR p_shared_with IS NULL OR p_expires_at IS NULL THEN
        RAISE EXCEPTION 'All share grant parameters are required';
    END IF;

    IF p_owner_id = p_shared_with THEN
        RAISE EXCEPTION 'Cannot share a certificate with its owner';
    END IF;

    IF p_expires_at <= NOW() OR p_expires_at > NOW() + INTERVAL '90 days' THEN
        RAISE EXCEPTION 'share expiry must be within 90 days';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM public.certificates c
        WHERE c.id = p_certificate_id
          AND c.owner_id = p_owner_id
    ) THEN
        RAISE EXCEPTION 'certificate owner mismatch';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM public.profiles p
        WHERE p.id = p_shared_with
          AND p.role = 'RECRUITER'
    ) THEN
        RAISE EXCEPTION 'share target must be a recruiter';
    END IF;

    PERFORM pg_advisory_xact_lock(
        hashtextextended(p_certificate_id::text || ':' || p_shared_with::text, 0)
    );

    UPDATE public.certificate_shares
    SET revoked_at = NOW()
    WHERE certificate_id = p_certificate_id
      AND shared_with = p_shared_with
      AND revoked_at IS NULL;

    RETURN QUERY
    INSERT INTO public.certificate_shares (
        id,
        certificate_id,
        owner_id,
        shared_with,
        created_at,
        expires_at
    ) VALUES (
        p_id,
        p_certificate_id,
        p_owner_id,
        p_shared_with,
        NOW(),
        p_expires_at
    )
    RETURNING *;
END;
$$;

REVOKE ALL ON FUNCTION public.grant_certificate_share(UUID, UUID, UUID, UUID, TIMESTAMPTZ)
    FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.grant_certificate_share(UUID, UUID, UUID, UUID, TIMESTAMPTZ)
    TO service_role;

-- 4. Atomic issuer key rotation RPC
-- Verifies active OWNER/ADMIN membership in an ACTIVE & APPROVED organization,
-- revokes prior ACTIVE keys for the organization, and registers the new key in one transaction.
CREATE OR REPLACE FUNCTION public.rotate_issuer_key(
    p_key_id TEXT,
    p_issuer_id UUID,
    p_public_key TEXT,
    p_created_by UUID
)
RETURNS SETOF public.issuer_keys
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF p_key_id IS NULL OR p_issuer_id IS NULL OR p_public_key IS NULL OR p_created_by IS NULL THEN
        RAISE EXCEPTION 'p_key_id, p_issuer_id, p_public_key, and p_created_by are required';
    END IF;

    IF p_public_key ~* 'PRIVATE[[:space:]]+KEY' THEN
        RAISE EXCEPTION 'Private key material is forbidden in issuer_keys';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM public.organization_members om
        JOIN public.organizations o ON o.id = om.organization_id
        JOIN public.profiles p ON p.id = om.profile_id
        WHERE om.organization_id = p_issuer_id
          AND om.profile_id = p_created_by
          AND om.status = 'ACTIVE'
          AND om.role IN ('OWNER', 'ADMIN')
          AND o.status = 'ACTIVE'
          AND o.approval_status = 'APPROVED'
          AND p.role IN ('ISSUER', 'SUPER_ADMIN')
    ) THEN
        RAISE EXCEPTION 'Actor is not an authorized OWNER/ADMIN of an active, approved organization';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(p_issuer_id::text, 1));

    UPDATE public.issuer_keys
    SET status = 'REVOKED',
        revoked_at = NOW()
    WHERE issuer_id = p_issuer_id
      AND status = 'ACTIVE';

    RETURN QUERY
    INSERT INTO public.issuer_keys (
        id,
        issuer_id,
        public_key,
        algorithm,
        status,
        created_at,
        created_by
    ) VALUES (
        p_key_id,
        p_issuer_id,
        p_public_key,
        'Ed25519',
        'ACTIVE',
        NOW(),
        p_created_by
    )
    RETURNING *;
END;
$$;

REVOKE ALL ON FUNCTION public.rotate_issuer_key(TEXT, UUID, TEXT, UUID)
    FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.rotate_issuer_key(TEXT, UUID, TEXT, UUID)
    TO service_role;

-- 5. Atomic organization registration RPC
-- Creates a PENDING organization, assigns the authenticated ISSUER/SUPER_ADMIN (or service-specified
-- owner profile) as its initial ACTIVE OWNER in organization_members, and writes an audit_logs row
-- within one atomic transaction. Prevents clients from self-assigning OWNER on arbitrary orgs or
-- registering organizations in APPROVED state.
CREATE OR REPLACE FUNCTION public.register_organization(
    p_name TEXT,
    p_owner_profile_id UUID DEFAULT NULL
)
RETURNS TABLE (
    organization_id UUID,
    name TEXT,
    status TEXT,
    approval_status TEXT,
    membership_id UUID,
    membership_role TEXT,
    membership_status TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_clean_name TEXT := NULLIF(btrim(p_name), '');
    v_actor_id UUID;
    v_actor_role TEXT;
    v_org_id UUID;
    v_membership_id UUID;
BEGIN
    IF v_clean_name IS NULL OR char_length(v_clean_name) > 200 THEN
        RAISE EXCEPTION 'Organization name must be 1 to 200 characters';
    END IF;

    IF public.is_service_role_or_direct_admin() THEN
        v_actor_id := COALESCE(p_owner_profile_id, auth.uid());
        IF v_actor_id IS NULL THEN
            RAISE EXCEPTION 'p_owner_profile_id is required when registering via service_role';
        END IF;
    ELSE
        v_actor_id := auth.uid();
        IF v_actor_id IS NULL THEN
            RAISE EXCEPTION 'Authentication is required to register an organization';
        END IF;
        IF p_owner_profile_id IS NOT NULL AND p_owner_profile_id <> v_actor_id THEN
            RAISE EXCEPTION 'Authenticated callers cannot register an organization for another profile';
        END IF;
    END IF;

    SELECT role
    INTO v_actor_role
    FROM public.profiles
    WHERE id = v_actor_id;

    IF v_actor_role IS NULL OR v_actor_role NOT IN ('ISSUER', 'SUPER_ADMIN') THEN
        RAISE EXCEPTION 'Only ISSUER or SUPER_ADMIN profiles may register an organization';
    END IF;

    INSERT INTO public.organizations (name, status, approval_status)
    VALUES (v_clean_name, 'ACTIVE', 'PENDING')
    RETURNING id INTO v_org_id;

    INSERT INTO public.organization_members (organization_id, profile_id, status, role)
    VALUES (v_org_id, v_actor_id, 'ACTIVE', 'OWNER')
    RETURNING id INTO v_membership_id;

    INSERT INTO public.audit_logs (actor_id, action, target_id, outcome, metadata)
    VALUES (
        v_actor_id,
        'ORGANIZATION_REGISTERED',
        v_org_id::text,
        'SUCCESS',
        jsonb_build_object(
            'name', v_clean_name,
            'approval_status', 'PENDING',
            'owner_profile_id', v_actor_id,
            'membership_id', v_membership_id
        )
    );

    RETURN QUERY
    SELECT
        v_org_id,
        v_clean_name,
        'ACTIVE'::TEXT,
        'PENDING'::TEXT,
        v_membership_id,
        'OWNER'::TEXT,
        'ACTIVE'::TEXT;
END;
$$;

REVOKE ALL ON FUNCTION public.register_organization(TEXT, UUID)
    FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.register_organization(TEXT, UUID)
    TO authenticated, service_role;
