-- ============================================================================
-- CERTISHIELD Comprehensive Database Validation & RLS Security Test Suite
-- Target: Staging / Local Supabase PostgreSQL (AFTER migrations 001 through 005)
-- Safety:
--   - Wrapped in BEGIN; ... ROLLBACK; so no test rows persist.
--   - NOTE on auth.users seeding: INSERT INTO auth.users (id, email) assumes
--     GoTrue defaults for instance_id/aud/role. On stricter GoTrue versions,
--     include instance_id/aud/role in the seed statement.
--   - NOTE on role switching: PostgREST requests are simulated by setting BOTH
--     request.jwt.claim.sub/role AND SET LOCAL ROLE authenticated/service_role.
--     Direct SQL maintenance blocks reset BOTH ROLE and JWT claims so
--     is_service_role_or_direct_admin() accurately distinguishes contexts.
-- ============================================================================

BEGIN;

-- ============================================================================
-- 1. SCHEMA, RLS, AND STORAGE BUCKET METADATA CHECKS
-- ============================================================================
DO $$
DECLARE
    v_expected TEXT[] := ARRAY[
        'profiles',
        'organizations',
        'organization_members',
        'issuer_keys',
        'certificates',
        'certificate_hashes',
        'document_content_fingerprints',
        'signature_records',
        'certificate_shares',
        'verification_records',
        'blockchain_records',
        'certificate_revocations',
        'audit_logs'
    ];
    v_tbl TEXT;
    v_rls BOOLEAN;
    v_public BOOLEAN;
    v_mime TEXT[];
BEGIN
    FOREACH v_tbl IN ARRAY v_expected LOOP
        SELECT c.relrowsecurity
        INTO v_rls
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relname = v_tbl
          AND c.relkind = 'r';

        IF v_rls IS NULL THEN
            RAISE EXCEPTION 'Missing table: public.%', v_tbl;
        END IF;
        IF NOT v_rls THEN
            RAISE EXCEPTION 'RLS is NOT enabled on public.%', v_tbl;
        END IF;
    END LOOP;

    SELECT public, allowed_mime_types
    INTO v_public, v_mime
    FROM storage.buckets
    WHERE id = 'certificates-private';

    IF v_public IS NULL THEN
        RAISE EXCEPTION 'Missing storage bucket certificates-private';
    END IF;
    IF v_public THEN
        RAISE EXCEPTION 'SECURITY FAILURE: certificates-private bucket must be private (public=false)';
    END IF;
    IF NOT ('application/pdf' = ANY (v_mime)) THEN
        RAISE EXCEPTION 'certificates-private must allow application/pdf';
    END IF;

    -- Confirm storage.objects has RLS enabled (managed by Supabase Storage)
    IF NOT EXISTS (
        SELECT 1
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'storage'
          AND c.relname = 'objects'
          AND c.relrowsecurity = TRUE
    ) THEN
        RAISE EXCEPTION 'SECURITY FAILURE: storage.objects does not have RLS enabled';
    END IF;

    RAISE NOTICE 'PASS: All 13 tables, private bucket, and storage.objects RLS verified.';
END $$;

-- ============================================================================
-- 2. FUNCTION EXECUTE PRIVILEGE RESTRICTIONS
-- ============================================================================
DO $$
DECLARE
    v_fn TEXT;
    v_service_only_funcs TEXT[] := ARRAY[
        'public.certishield_canonical_jsonb(jsonb)',
        'public.append_ledger_block(jsonb)',
        'public.grant_certificate_share(uuid, uuid, uuid, uuid, timestamptz)',
        'public.rotate_issuer_key(text, uuid, text, uuid)',
        'public.is_service_role_or_direct_admin()'
    ];
    v_auth_or_service_funcs TEXT[] := ARRAY[
        'public.register_organization(text, uuid)',
        'public.current_profile_role()',
        'public.is_super_admin()',
        'public.is_active_org_member(uuid, text[])',
        'public.is_org_member_any_status(uuid)',
        'public.is_recruiter_profile(uuid)',
        'public.has_active_share(uuid)',
        'public.can_read_certificate(uuid)'
    ];
BEGIN
    FOREACH v_fn IN ARRAY v_service_only_funcs LOOP
        IF has_function_privilege('public', v_fn, 'EXECUTE')
           OR has_function_privilege('anon', v_fn, 'EXECUTE')
           OR has_function_privilege('authenticated', v_fn, 'EXECUTE') THEN
            RAISE EXCEPTION 'SECURITY FAILURE: non-service role has EXECUTE on %', v_fn;
        END IF;
        IF NOT has_function_privilege('service_role', v_fn, 'EXECUTE') THEN
            RAISE EXCEPTION 'service_role lacks EXECUTE on %', v_fn;
        END IF;
    END LOOP;

    FOREACH v_fn IN ARRAY v_auth_or_service_funcs LOOP
        IF has_function_privilege('public', v_fn, 'EXECUTE')
           OR has_function_privilege('anon', v_fn, 'EXECUTE') THEN
            RAISE EXCEPTION 'SECURITY FAILURE: PUBLIC or anon has EXECUTE on %', v_fn;
        END IF;
        IF NOT has_function_privilege('authenticated', v_fn, 'EXECUTE')
           OR NOT has_function_privilege('service_role', v_fn, 'EXECUTE') THEN
            RAISE EXCEPTION 'authenticated/service_role lacks EXECUTE on %', v_fn;
        END IF;
    END LOOP;

    RAISE NOTICE 'PASS: All RPC and helper function EXECUTE privileges verified.';
END $$;

-- ============================================================================
-- 3. END-TO-END SECURITY, RLS, REGISTRATION, LEDGER & STORAGE TESTS
-- ============================================================================
DO $$
DECLARE
    v_student_a UUID := '11111111-1111-4111-8111-111111111111';
    v_student_b UUID := '22222222-2222-4222-8222-222222222222';
    v_issuer_owner UUID := '33333333-3333-4333-8333-333333333333';
    v_issuer_admin UUID := '34343434-3434-4343-8434-343434343434';
    v_issuer_signer UUID := '44444444-4444-4444-8444-444444444444';
    v_recruiter UUID := '55555555-5555-4555-8555-555555555555';
    v_recruiter_unshared UUID := '56565656-5656-4565-8565-565656565656';
    v_super_admin UUID := '57575757-5757-4575-8575-575757575757';
    v_other_org_owner UUID := '55555555-6666-4666-8666-666666666666';

    v_org_approved UUID := '66666666-6666-4666-8666-666666666666';
    v_org_pending UUID := '77777777-7777-4777-8777-777777777777';
    v_org_inactive UUID := '78787878-7878-4787-8787-787878787878';
    v_org_other UUID := '77777777-8888-4888-8888-888888888888';

    v_cert_a UUID := '88888888-8888-4888-8888-888888888888';
    v_cert_b UUID := '99999999-9999-4999-8999-999999999999';
    v_cert_c UUID := '9a9a9a9a-9a9a-49a9-89a9-9a9a9a9a9a9a';
    v_cert_reissue UUID := '9b9b9b9b-9b9b-49b9-89b9-9b9b9b9b9b9b';

    v_key_a_storage TEXT := 'aaaaaaaa-1111-4111-8111-111111111111.pdf';
    v_key_b_storage TEXT := 'bbbbbbbb-2222-4222-8222-222222222222.pdf';
    v_key_c_storage TEXT := 'cccccccc-3333-4333-8333-333333333333.pdf';

    v_share_active UUID := 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    v_share_student UUID := 'abababab-abab-4bab-8bab-abababababab';
    v_share_expired UUID := 'acacacac-acac-4cac-8cac-acacacacacac';

    v_reg_result RECORD;
    v_service_reg_result RECORD;
    v_genesis_hash TEXT;
    v_block1_hash TEXT;
    v_block2_hash TEXT;
    v_payload JSONB;
    v_count INT;
    v_org_count_before INT;
    v_member_count_before INT;
BEGIN
    -- Clear any prior JWT session GUCs for initial direct SQL setup
    PERFORM set_config('request.jwt.claim.sub', '', true);
    PERFORM set_config('request.jwt.claim.role', '', true);

    INSERT INTO auth.users (id, email)
    VALUES
        (v_student_a, 'student-a@test.local'),
        (v_student_b, 'student-b@test.local'),
        (v_issuer_owner, 'issuer-owner@test.local'),
        (v_issuer_admin, 'issuer-admin@test.local'),
        (v_issuer_signer, 'issuer-signer@test.local'),
        (v_recruiter, 'recruiter@test.local'),
        (v_recruiter_unshared, 'recruiter-unshared@test.local'),
        (v_super_admin, 'super-admin@test.local'),
        (v_other_org_owner, 'other-org-owner@test.local')
    ON CONFLICT (id) DO NOTHING;

    UPDATE public.profiles SET role = 'ISSUER'
        WHERE id IN (v_issuer_owner, v_issuer_admin, v_issuer_signer, v_other_org_owner);
    UPDATE public.profiles SET role = 'RECRUITER'
        WHERE id IN (v_recruiter, v_recruiter_unshared);
    UPDATE public.profiles SET role = 'SUPER_ADMIN'
        WHERE id = v_super_admin;

    INSERT INTO public.organizations (id, name, status, approval_status)
    VALUES
        (v_org_approved, 'Approved University', 'ACTIVE', 'APPROVED'),
        (v_org_pending, 'Pending College', 'ACTIVE', 'PENDING'),
        (v_org_inactive, 'Suspended University', 'SUSPENDED', 'APPROVED'),
        (v_org_other, 'Other Approved Institute', 'ACTIVE', 'APPROVED');

    INSERT INTO public.organization_members (organization_id, profile_id, status, role)
    VALUES
        (v_org_approved, v_issuer_owner, 'ACTIVE', 'OWNER'),
        (v_org_approved, v_issuer_admin, 'ACTIVE', 'ADMIN'),
        (v_org_approved, v_issuer_signer, 'ACTIVE', 'ISSUER'),
        (v_org_pending, v_issuer_owner, 'ACTIVE', 'OWNER'),
        (v_org_inactive, v_issuer_owner, 'ACTIVE', 'OWNER'),
        (v_org_other, v_other_org_owner, 'ACTIVE', 'OWNER');

    INSERT INTO public.certificates (id, owner_id, issuer_id, created_by, storage_key, sha256, status)
    VALUES
        (v_cert_a, v_student_a, v_org_approved, v_issuer_owner, v_key_a_storage, repeat('a', 64), 'ACTIVE'),
        (v_cert_b, v_student_b, NULL, v_student_b, v_key_b_storage, repeat('b', 64), 'ACTIVE'),
        (v_cert_c, v_student_b, NULL, v_student_b, v_key_c_storage, repeat('c', 64), 'ACTIVE');

    -- Seed private storage objects (simulating backend service upload)
    INSERT INTO storage.objects (bucket_id, name, owner)
    VALUES
        ('certificates-private', v_key_a_storage, v_student_a),
        ('certificates-private', v_key_b_storage, v_student_b);

    -- ========================================================================
    -- 3A. SIMULATED SERVICE_ROLE JWT CONTEXT: KEY ROTATION, LEDGER & ORG RPC
    -- ========================================================================
    PERFORM set_config('request.jwt.claim.sub', '', true);
    PERFORM set_config('request.jwt.claim.role', 'service_role', true);
    SET LOCAL ROLE service_role;

    -- Approved org key rotation succeeds; pending & inactive orgs fail
    PERFORM public.rotate_issuer_key('key-approved-1', v_org_approved, '-----BEGIN PUBLIC KEY-----TEST-----END PUBLIC KEY-----', v_issuer_owner);

    BEGIN
        PERFORM public.rotate_issuer_key('key-pending-1', v_org_pending, '-----BEGIN PUBLIC KEY-----TEST-----END PUBLIC KEY-----', v_issuer_owner);
        RAISE EXCEPTION 'SECURITY FAILURE: unapproved org rotated key';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        PERFORM public.rotate_issuer_key('key-inactive-1', v_org_inactive, '-----BEGIN PUBLIC KEY-----TEST-----END PUBLIC KEY-----', v_issuer_owner);
        RAISE EXCEPTION 'SECURITY FAILURE: suspended org rotated key';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- Service-role register_organization tests
    SELECT * INTO v_service_reg_result
    FROM public.register_organization('Service Registered University', v_issuer_owner);
    IF v_service_reg_result.approval_status <> 'PENDING' OR v_service_reg_result.membership_role <> 'OWNER' THEN
        RAISE EXCEPTION 'service_role register_organization failed';
    END IF;

    BEGIN
        PERFORM * FROM public.register_organization('Missing Owner', NULL);
        RAISE EXCEPTION 'SECURITY FAILURE: service_role register_organization accepted NULL owner';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        PERFORM * FROM public.register_organization('Student Owner Attempt', v_student_a);
        RAISE EXCEPTION 'SECURITY FAILURE: service_role assigned STUDENT as org OWNER';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- Ledger RPC: Invalid genesis rejected, valid genesis accepted, Block #1 accepted, stale head rejected,
    -- Block #2 empty-string issuer_id normalized to JSON null, invalid hash rejected, skipped index rejected
    BEGIN
        PERFORM public.append_ledger_block(jsonb_build_object(
            'id', '00000000-0000-0000-0000-000000000000',
            'block_index', 1,
            'transaction_id', 'GENESIS',
            'certificate_id', NULL,
            'fingerprint', repeat('0', 64),
            'issuer_id', NULL,
            'event_type', 'GENESIS',
            'timestamp', '1970-01-01T00:00:00.000Z',
            'previous_hash', repeat('0', 64),
            'block_hash', repeat('1', 64)
        ));
        RAISE EXCEPTION 'SECURITY FAILURE: invalid genesis accepted';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    v_payload := jsonb_build_object(
        'index', 0,
        'blockId', '00000000-0000-0000-0000-000000000000',
        'transactionId', 'GENESIS',
        'certificateId', 'GENESIS',
        'certificateRef', 'GENESIS',
        'fingerprint', repeat('0', 64),
        'issuerRef', NULL,
        'eventType', 'GENESIS',
        'timestamp', '1970-01-01T00:00:00.000Z',
        'previousHash', repeat('0', 64)
    );
    v_genesis_hash := encode(extensions.digest(convert_to(public.certishield_canonical_jsonb(v_payload), 'UTF8'), 'sha256'), 'hex');

    PERFORM public.append_ledger_block(jsonb_build_object(
        'id', '00000000-0000-0000-0000-000000000000',
        'block_index', 0,
        'transaction_id', 'GENESIS',
        'certificate_id', NULL,
        'fingerprint', repeat('0', 64),
        'issuer_id', NULL,
        'event_type', 'GENESIS',
        'timestamp', '1970-01-01T00:00:00.000Z',
        'previous_hash', repeat('0', 64),
        'block_hash', v_genesis_hash
    ));

    v_payload := jsonb_build_object(
        'index', 1,
        'blockId', 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
        'transactionId', 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
        'certificateId', v_cert_a::text,
        'certificateRef', v_cert_a::text,
        'fingerprint', repeat('a', 64),
        'issuerRef', lower(v_org_approved::text),
        'eventType', 'SIGNATURE_VERIFIED',
        'timestamp', '2026-12-11T12:00:00.000Z',
        'previousHash', v_genesis_hash
    );
    v_block1_hash := encode(extensions.digest(convert_to(public.certishield_canonical_jsonb(v_payload), 'UTF8'), 'sha256'), 'hex');

    -- Pass uppercase issuer_id to verify canonical lowercase normalization
    PERFORM public.append_ledger_block(jsonb_build_object(
        'id', 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
        'block_index', 1,
        'transaction_id', 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
        'certificate_id', v_cert_a::text,
        'fingerprint', repeat('a', 64),
        'issuer_id', upper(v_org_approved::text),
        'event_type', 'SIGNATURE_VERIFIED',
        'timestamp', '2026-12-11T12:00:00.000Z',
        'previous_hash', v_genesis_hash,
        'block_hash', v_block1_hash
    ));

    -- Stale head rejection
    BEGIN
        PERFORM public.append_ledger_block(jsonb_build_object(
            'id', 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
            'block_index', 1,
            'transaction_id', 'ffffffff-ffff-4fff-8fff-ffffffffffff',
            'certificate_id', v_cert_a::text,
            'fingerprint', repeat('a', 64),
            'issuer_id', v_org_approved::text,
            'event_type', 'SIGNATURE_VERIFIED',
            'timestamp', '2026-12-11T12:00:00.000Z',
            'previous_hash', v_genesis_hash,
            'block_hash', v_block1_hash
        ));
        RAISE EXCEPTION 'Stale ledger head should have been rejected';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM NOT LIKE '%ledger head changed%' THEN
            RAISE EXCEPTION 'Expected ledger head changed error, got: %', SQLERRM;
        END IF;
    END;

    -- Block #2 with empty-string issuer_id -> normalized to JSON null
    v_payload := jsonb_build_object(
        'index', 2,
        'blockId', '12121212-1212-4121-8121-121212121212',
        'transactionId', '13131313-1313-4131-8131-131313131313',
        'certificateId', v_cert_b::text,
        'certificateRef', v_cert_b::text,
        'fingerprint', repeat('b', 64),
        'issuerRef', NULL,
        'eventType', 'CERTIFICATE_REGISTERED',
        'timestamp', '2026-12-11T12:01:00.000Z',
        'previousHash', v_block1_hash
    );
    v_block2_hash := encode(extensions.digest(convert_to(public.certishield_canonical_jsonb(v_payload), 'UTF8'), 'sha256'), 'hex');

    PERFORM public.append_ledger_block(jsonb_build_object(
        'id', '12121212-1212-4121-8121-121212121212',
        'block_index', 2,
        'transaction_id', '13131313-1313-4131-8131-131313131313',
        'certificate_id', v_cert_b::text,
        'fingerprint', repeat('b', 64),
        'issuer_id', '',
        'event_type', 'CERTIFICATE_REGISTERED',
        'timestamp', '2026-12-11T12:01:00.000Z',
        'previous_hash', v_block1_hash,
        'block_hash', v_block2_hash
    ));

    -- Mismatched block hash rejected
    BEGIN
        PERFORM public.append_ledger_block(jsonb_build_object(
            'id', '14141414-1414-4141-8141-141414141414',
            'block_index', 3,
            'transaction_id', '15151515-1515-4151-8151-151515151515',
            'certificate_id', v_cert_b::text,
            'fingerprint', repeat('b', 64),
            'issuer_id', NULL,
            'event_type', 'CERTIFICATE_REGISTERED',
            'timestamp', '2026-12-11T12:02:00.000Z',
            'previous_hash', v_block2_hash,
            'block_hash', repeat('9', 64)
        ));
        RAISE EXCEPTION 'SECURITY FAILURE: mismatched block hash accepted';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- ========================================================================
    -- 3B. AUTHENTICATED STUDENT A TESTS
    -- ========================================================================
    RESET ROLE;
    PERFORM set_config('request.jwt.claim.sub', v_student_a::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
    SET LOCAL ROLE authenticated;

    -- Student A sees only cert_a and storage object for cert_a (not cert_b)
    SELECT count(*) INTO v_count FROM public.certificates;
    IF v_count <> 1 THEN
        RAISE EXCEPTION 'RLS FAILURE: Student A should see 1 certificate, saw %', v_count;
    END IF;

    SELECT count(*) INTO v_count FROM storage.objects WHERE bucket_id = 'certificates-private';
    IF v_count <> 1 THEN
        RAISE EXCEPTION 'STORAGE RLS FAILURE: Student A should read 1 private object, saw %', v_count;
    END IF;

    -- Authenticated user cannot directly upload, modify, or delete storage objects
    BEGIN
        INSERT INTO storage.objects (bucket_id, name, owner)
        VALUES ('certificates-private', 'dddddddd-4444-4444-8444-444444444444.pdf', v_student_a);
        RAISE EXCEPTION 'SECURITY FAILURE: Student directly inserted storage object';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        DELETE FROM storage.objects WHERE bucket_id = 'certificates-private' AND name = v_key_a_storage;
        GET DIAGNOSTICS v_count = ROW_COUNT;
        IF v_count > 0 THEN
            RAISE EXCEPTION 'SECURITY FAILURE: Student directly deleted storage object';
        END IF;
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- Student cannot forge issuer_id or signature on certificate insert
    BEGIN
        INSERT INTO public.certificates (id, owner_id, issuer_id, storage_key, sha256, status)
        VALUES (gen_random_uuid(), v_student_a, v_org_approved, 'eeeeeeee-5555-4555-8555-555555555555.pdf', repeat('1', 64), 'ACTIVE');
        RAISE EXCEPTION 'SECURITY FAILURE: Student inserted certificate with issuer_id';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- Student cannot read Recruiter profile or escalate own role
    SELECT count(*) INTO v_count FROM public.profiles WHERE id = v_recruiter;
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'RLS FAILURE: Student A disclosed another user profile';
    END IF;

    BEGIN
        UPDATE public.profiles SET role = 'SUPER_ADMIN' WHERE id = v_student_a;
        GET DIAGNOSTICS v_count = ROW_COUNT;
        IF v_count > 0 THEN
            RAISE EXCEPTION 'SECURITY FAILURE: Student escalated own role';
        END IF;
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- Student rejected from register_organization
    BEGIN
        PERFORM * FROM public.register_organization('Unauthorized Student Org');
        RAISE EXCEPTION 'SECURITY FAILURE: Student registered an organization';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- Share grant tests
    INSERT INTO public.certificate_shares (id, certificate_id, owner_id, shared_with, expires_at)
    VALUES (v_share_student, v_cert_a, v_student_a, v_recruiter, NOW() + INTERVAL '7 days');

    BEGIN
        INSERT INTO public.certificate_shares (id, certificate_id, owner_id, shared_with, expires_at)
        VALUES (gen_random_uuid(), v_cert_a, v_student_a, v_student_b, NOW() + INTERVAL '7 days');
        RAISE EXCEPTION 'SECURITY FAILURE: Student shared certificate with non-recruiter';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- ========================================================================
    -- 3C. AUTHENTICATED ISSUER (NON-ADMIN) & STORAGE & INITIAL ASSIGNMENT TESTS
    -- ========================================================================
    RESET ROLE;
    PERFORM set_config('request.jwt.claim.sub', v_issuer_signer::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
    SET LOCAL ROLE authenticated;

    -- ISSUER reads approved org certificates, keys, and permitted private storage object
    SELECT count(*) INTO v_count FROM public.certificates;
    IF v_count <> 1 THEN
        RAISE EXCEPTION 'RLS FAILURE: ISSUER should see 1 org certificate, saw %', v_count;
    END IF;

    SELECT count(*) INTO v_count FROM public.issuer_keys WHERE issuer_id = v_org_approved;
    IF v_count <> 1 THEN
        RAISE EXCEPTION 'RLS FAILURE: ISSUER should read approved org key';
    END IF;

    SELECT count(*) INTO v_count FROM storage.objects WHERE bucket_id = 'certificates-private' AND name = v_key_a_storage;
    IF v_count <> 1 THEN
        RAISE EXCEPTION 'STORAGE RLS FAILURE: ISSUER should read permitted org object';
    END IF;

    -- ISSUER cannot revoke certificates or register keys
    BEGIN
        UPDATE public.certificates SET status = 'REVOKED' WHERE id = v_cert_a;
        GET DIAGNOSTICS v_count = ROW_COUNT;
        IF v_count > 0 THEN
            RAISE EXCEPTION 'SECURITY FAILURE: ISSUER revoked certificate';
        END IF;
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        INSERT INTO public.issuer_keys (id, issuer_id, created_by, public_key)
        VALUES ('key-by-issuer', v_org_approved, v_issuer_signer, '-----BEGIN PUBLIC KEY-----BAD-----END PUBLIC KEY-----');
        RAISE EXCEPTION 'SECURITY FAILURE: ISSUER registered key';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- Initial issuer assignment fails if metadata is mutated, succeeds cleanly when only issuer_id/created_by set
    BEGIN
        UPDATE public.certificates
        SET issuer_id = v_org_approved,
            created_by = v_issuer_signer,
            metadata = '{"tampered": true}'::jsonb
        WHERE id = v_cert_b;
        RAISE EXCEPTION 'SECURITY FAILURE: Initial issuer assignment modified certificate metadata';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    IF NOT EXISTS (
        SELECT 1 FROM public.certificates
        WHERE id = v_cert_b AND issuer_id IS NULL AND created_by = v_student_b
          AND metadata IS DISTINCT FROM '{"tampered": true}'::jsonb
    ) THEN
        RAISE EXCEPTION 'TEST SETUP FAILURE: Rejected initial issuer assignment changed certificate data';
    END IF;

    UPDATE public.certificates
    SET issuer_id = v_org_approved,
        created_by = v_issuer_signer
    WHERE id = v_cert_b;

    IF NOT EXISTS (
        SELECT 1 FROM public.certificates
        WHERE id = v_cert_b AND issuer_id = v_org_approved AND created_by = v_issuer_signer
    ) THEN
        RAISE EXCEPTION 'RLS FAILURE: Authorized initial issuer assignment did not persist';
    END IF;

    -- ========================================================================
    -- 3D. AUTHENTICATED ADMIN VS OWNER MEMBERSHIP TESTS
    -- ========================================================================
    RESET ROLE;
    PERFORM set_config('request.jwt.claim.sub', v_issuer_admin::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
    SET LOCAL ROLE authenticated;

    -- ADMIN cannot promote self or ISSUER to OWNER, modify OWNER row, or transfer org/profile
    BEGIN
        UPDATE public.organization_members
        SET role = 'OWNER'
        WHERE organization_id = v_org_approved AND profile_id = v_issuer_admin;
        GET DIAGNOSTICS v_count = ROW_COUNT;
        IF v_count > 0 THEN
            RAISE EXCEPTION 'SECURITY FAILURE: ADMIN self-promoted to OWNER';
        END IF;
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        UPDATE public.organization_members
        SET role = 'OWNER'
        WHERE organization_id = v_org_approved AND profile_id = v_issuer_signer;
        GET DIAGNOSTICS v_count = ROW_COUNT;
        IF v_count > 0 THEN
            RAISE EXCEPTION 'SECURITY FAILURE: ADMIN promoted ISSUER to OWNER';
        END IF;
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        UPDATE public.organization_members
        SET status = 'REVOKED'
        WHERE organization_id = v_org_approved AND profile_id = v_issuer_owner;
        GET DIAGNOSTICS v_count = ROW_COUNT;
        IF v_count > 0 THEN
            RAISE EXCEPTION 'SECURITY FAILURE: ADMIN modified OWNER membership row';
        END IF;
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        UPDATE public.organization_members
        SET organization_id = v_org_other
        WHERE organization_id = v_org_approved AND profile_id = v_issuer_signer;
        RAISE EXCEPTION 'SECURITY FAILURE: ADMIN transferred membership across organizations';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        UPDATE public.organization_members
        SET profile_id = v_student_a
        WHERE organization_id = v_org_approved AND profile_id = v_issuer_signer;
        RAISE EXCEPTION 'SECURITY FAILURE: ADMIN reassigned membership profile_id';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- ========================================================================
    -- 3E. AUTHENTICATED OWNER, REGISTER_ORGANIZATION, REISSUE, REVOCATION & AUDIT
    -- ========================================================================
    RESET ROLE;
    PERFORM set_config('request.jwt.claim.sub', '', true);
    PERFORM set_config('request.jwt.claim.role', '', true);
    SELECT count(*) INTO v_org_count_before FROM public.organizations;
    SELECT count(*) INTO v_member_count_before FROM public.organization_members;

    PERFORM set_config('request.jwt.claim.sub', v_issuer_owner::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
    SET LOCAL ROLE authenticated;

    -- Unapproved/inactive org cannot assign issuer_id to cert_c
    BEGIN
        UPDATE public.certificates
        SET issuer_id = v_org_pending,
            created_by = v_issuer_owner
        WHERE id = v_cert_c;
        RAISE EXCEPTION 'SECURITY FAILURE: Pending org assigned issuer_id on certificate';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        UPDATE public.certificates
        SET issuer_id = v_org_inactive,
            created_by = v_issuer_owner
        WHERE id = v_cert_c;
        RAISE EXCEPTION 'SECURITY FAILURE: Inactive org assigned issuer_id on certificate';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- OWNER cannot self-approve pending org or insert direct org row
    BEGIN
        UPDATE public.organizations SET approval_status = 'APPROVED' WHERE id = v_org_pending;
        GET DIAGNOSTICS v_count = ROW_COUNT;
        IF v_count > 0 THEN
            RAISE EXCEPTION 'SECURITY FAILURE: Org owner self-approved organization';
        END IF;
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        INSERT INTO public.organizations (name, status, approval_status)
        VALUES ('Direct Bypass Org', 'ACTIVE', 'PENDING');
        RAISE EXCEPTION 'SECURITY FAILURE: Non-admin inserted directly into organizations';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- register_organization() negative cases: other user UUID, NULL/blank/whitespace/oversized name
    BEGIN
        PERFORM * FROM public.register_organization('Spoofed Owner Org', v_issuer_admin);
        RAISE EXCEPTION 'SECURITY FAILURE: Authenticated caller supplied another p_owner_profile_id';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        PERFORM * FROM public.register_organization(NULL);
        RAISE EXCEPTION 'SECURITY FAILURE: NULL org name accepted';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        PERFORM * FROM public.register_organization('');
        RAISE EXCEPTION 'SECURITY FAILURE: Empty org name accepted';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        PERFORM * FROM public.register_organization('   ');
        RAISE EXCEPTION 'SECURITY FAILURE: Whitespace org name accepted';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        PERFORM * FROM public.register_organization(repeat('X', 201));
        RAISE EXCEPTION 'SECURITY FAILURE: Oversized org name accepted';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- Verify zero partial records leaked from failed register_organization() calls
    RESET ROLE;
    PERFORM set_config('request.jwt.claim.sub', '', true);
    PERFORM set_config('request.jwt.claim.role', '', true);
    IF (SELECT count(*) FROM public.organizations) <> v_org_count_before
       OR (SELECT count(*) FROM public.organization_members) <> v_member_count_before THEN
        RAISE EXCEPTION 'ATOMICITY FAILURE: Failed register_organization calls left partial rows';
    END IF;

    -- Valid authenticated ISSUER registration via register_organization()
    PERFORM set_config('request.jwt.claim.sub', v_issuer_owner::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
    SET LOCAL ROLE authenticated;

    SELECT * INTO v_reg_result FROM public.register_organization('Atomic Registered College');
    IF v_reg_result.approval_status <> 'PENDING' OR v_reg_result.membership_role <> 'OWNER' THEN
        RAISE EXCEPTION 'register_organization did not create PENDING org + OWNER membership';
    END IF;

    -- Registering owner can view their own PENDING org via RLS
    SELECT count(*) INTO v_count
    FROM public.organizations
    WHERE id = v_reg_result.organization_id AND approval_status = 'PENDING';
    IF v_count <> 1 THEN
        RAISE EXCEPTION 'RLS FAILURE: Registering OWNER cannot view their PENDING organization';
    END IF;

    -- Newly registered PENDING org must NOT grant active issuer privileges
    IF public.is_active_org_member(v_reg_result.organization_id, ARRAY['OWNER']) THEN
        RAISE EXCEPTION 'SECURITY FAILURE: Unapproved registered org granted active issuer privileges';
    END IF;

    -- Verify ORGANIZATION_REGISTERED audit log created
    RESET ROLE;
    PERFORM set_config('request.jwt.claim.sub', '', true);
    PERFORM set_config('request.jwt.claim.role', '', true);
    SELECT count(*) INTO v_count
    FROM public.audit_logs
    WHERE action = 'ORGANIZATION_REGISTERED'
      AND target_id = v_reg_result.organization_id::text
      AND actor_id = v_issuer_owner;
    IF v_count <> 1 THEN
        RAISE EXCEPTION 'AUDIT FAILURE: Missing ORGANIZATION_REGISTERED audit record';
    END IF;

    -- Resume as v_issuer_owner for certificate immutability, reissue, and revocation checks
    PERFORM set_config('request.jwt.claim.sub', v_issuer_owner::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
    SET LOCAL ROLE authenticated;

    -- Direct self-assignment as OWNER on another org remains blocked
    BEGIN
        INSERT INTO public.organization_members (organization_id, profile_id, status, role)
        VALUES (v_org_other, v_issuer_owner, 'ACTIVE', 'OWNER');
        RAISE EXCEPTION 'SECURITY FAILURE: Direct client insert allowed self-assignment as OWNER';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- Immutable certificate fields cannot change (sha256, storage_key, signature, owner_id, issuer_id)
    BEGIN
        UPDATE public.certificates SET sha256 = repeat('f', 64) WHERE id = v_cert_a;
        RAISE EXCEPTION 'SECURITY FAILURE: Immutable sha256 modified';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        UPDATE public.certificates SET storage_key = 'ffffffff-9999-4999-8999-999999999999.pdf' WHERE id = v_cert_a;
        RAISE EXCEPTION 'SECURITY FAILURE: Immutable storage_key modified';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        UPDATE public.certificates SET signature = 'forged-sig' WHERE id = v_cert_a;
        RAISE EXCEPTION 'SECURITY FAILURE: Signature forged outside backend signing workflow';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        UPDATE public.certificates SET owner_id = v_student_b WHERE id = v_cert_a;
        RAISE EXCEPTION 'SECURITY FAILURE: Certificate owner_id mutated';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        UPDATE public.certificates SET issuer_id = v_org_other WHERE id = v_cert_a;
        RAISE EXCEPTION 'SECURITY FAILURE: Certificate issuer_id reassigned';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- Reissue fails while previous certificate is ACTIVE, succeeds after revocation
    BEGIN
        INSERT INTO public.certificates (id, owner_id, issuer_id, created_by, storage_key, sha256, status, metadata)
        VALUES (
            gen_random_uuid(), v_student_a, v_org_approved, v_issuer_owner,
            'dddddddd-3333-4333-8333-333333333333.pdf', repeat('d', 64), 'ACTIVE',
            jsonb_build_object('previousCertificateId', v_cert_a::text)
        );
        RAISE EXCEPTION 'SECURITY FAILURE: Reissued certificate while previous certificate was ACTIVE';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- Authorized OWNER revokes v_cert_a and inserts matching revocation record
    UPDATE public.certificates SET status = 'REVOKED' WHERE id = v_cert_a;
    INSERT INTO public.certificate_revocations (certificate_id, issuer_id, reason, created_by)
    VALUES (v_cert_a, v_org_approved, 'Authorized test revocation', v_issuer_owner);

    -- New signatures cannot be created for a REVOKED certificate
    BEGIN
        INSERT INTO public.signature_records (certificate_id, issuer_key_id, signature, signed_payload, signed_payload_hash)
        VALUES (v_cert_a, 'key-approved-1', 'sig-after-revoke', '{}'::jsonb, repeat('a', 64));
        RAISE EXCEPTION 'SECURITY FAILURE: Signature created for REVOKED certificate';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- Reissue fails for mismatched owner_id, succeeds for matching owner_id & issuer_id
    BEGIN
        INSERT INTO public.certificates (id, owner_id, issuer_id, created_by, storage_key, sha256, status, metadata)
        VALUES (
            gen_random_uuid(), v_student_b, v_org_approved, v_issuer_owner,
            'dddddddd-3333-4333-8333-333333333333.pdf', repeat('d', 64), 'ACTIVE',
            jsonb_build_object('previousCertificateId', v_cert_a::text)
        );
        RAISE EXCEPTION 'SECURITY FAILURE: Reissued certificate with mismatched owner_id';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    INSERT INTO public.certificates (id, owner_id, issuer_id, created_by, storage_key, sha256, status, metadata)
    VALUES (
        v_cert_reissue, v_student_a, v_org_approved, v_issuer_owner,
        'eeeeeeee-4444-4444-8444-444444444444.pdf', repeat('e', 64), 'ACTIVE',
        jsonb_build_object('previousCertificateId', v_cert_a::text)
    );

    -- Cross-organization revocation, ledger write denial, and audit log immutability
    RESET ROLE;
    PERFORM set_config('request.jwt.claim.sub', v_other_org_owner::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
    SET LOCAL ROLE authenticated;

    BEGIN
        INSERT INTO public.certificate_revocations (certificate_id, issuer_id, reason, created_by)
        VALUES (v_cert_b, v_org_other, 'Cross-org attack', v_other_org_owner);
        RAISE EXCEPTION 'SECURITY FAILURE: Cross-organization revocation succeeded';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        INSERT INTO public.blockchain_records (block_index, transaction_id, certificate_id, fingerprint, event_type, timestamp, previous_hash, block_hash)
        VALUES (99, 'direct-hack', v_cert_a, repeat('a', 64), 'CERTIFICATE_REGISTERED', NOW(), repeat('0', 64), repeat('1', 64));
        RAISE EXCEPTION 'SECURITY FAILURE: Direct write to blockchain_records succeeded';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        UPDATE public.blockchain_records SET event_type = 'CERTIFICATE_REVOKED' WHERE block_index = 1;
        GET DIAGNOSTICS v_count = ROW_COUNT;
        IF v_count > 0 THEN
            RAISE EXCEPTION 'SECURITY FAILURE: Ordinary user updated blockchain_records';
        END IF;
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        UPDATE public.audit_logs SET outcome = 'FAILURE';
        GET DIAGNOSTICS v_count = ROW_COUNT;
        IF v_count > 0 THEN
            RAISE EXCEPTION 'SECURITY FAILURE: Ordinary user updated audit_logs';
        END IF;
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    BEGIN
        DELETE FROM public.audit_logs;
        RAISE EXCEPTION 'SECURITY FAILURE: Ordinary user deleted audit_logs';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- ========================================================================
    -- 3F. RECRUITER SHARE ISOLATION, EXPIRY, REVOCATION & UNSHARED RECRUITER
    -- ========================================================================
    RESET ROLE;
    PERFORM set_config('request.jwt.claim.sub', v_recruiter::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
    SET LOCAL ROLE authenticated;

    -- RECRUITER cannot call register_organization()
    BEGIN
        PERFORM * FROM public.register_organization('Unauthorized Recruiter Org');
        RAISE EXCEPTION 'SECURITY FAILURE: Recruiter registered an organization';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'SECURITY FAILURE%' THEN RAISE; END IF;
    END;

    -- Shared recruiter sees cert_a and its private storage object
    SELECT count(*) INTO v_count FROM public.certificates;
    IF v_count <> 1 THEN
        RAISE EXCEPTION 'RLS FAILURE: Recruiter should see 1 shared certificate, saw %', v_count;
    END IF;

    SELECT count(*) INTO v_count FROM storage.objects WHERE bucket_id = 'certificates-private';
    IF v_count <> 1 THEN
        RAISE EXCEPTION 'STORAGE RLS FAILURE: Shared recruiter should read 1 object, saw %', v_count;
    END IF;

    -- Unshared recruiter sees 0 certificates and 0 storage objects
    RESET ROLE;
    PERFORM set_config('request.jwt.claim.sub', v_recruiter_unshared::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
    SET LOCAL ROLE authenticated;

    SELECT count(*) INTO v_count FROM public.certificates;
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'RLS FAILURE: Unshared recruiter saw % certificates', v_count;
    END IF;

    SELECT count(*) INTO v_count FROM storage.objects WHERE bucket_id = 'certificates-private';
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'STORAGE RLS FAILURE: Unshared recruiter saw % private objects', v_count;
    END IF;

    -- Revoke share as student_a and verify recruiter immediately loses access
    RESET ROLE;
    PERFORM set_config('request.jwt.claim.sub', v_student_a::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
    SET LOCAL ROLE authenticated;

    UPDATE public.certificate_shares SET revoked_at = NOW() WHERE id = v_share_student;

    RESET ROLE;
    PERFORM set_config('request.jwt.claim.sub', v_recruiter::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
    SET LOCAL ROLE authenticated;

    SELECT count(*) INTO v_count FROM public.certificates;
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'RLS FAILURE: Recruiter still saw certificate after share revocation';
    END IF;

    -- Expired share denies access (created via service_role context)
    RESET ROLE;
    PERFORM set_config('request.jwt.claim.sub', '', true);
    PERFORM set_config('request.jwt.claim.role', 'service_role', true);
    SET LOCAL ROLE service_role;

    INSERT INTO public.certificate_shares (id, certificate_id, owner_id, shared_with, created_at, expires_at)
    VALUES (v_share_expired, v_cert_a, v_student_a, v_recruiter, NOW() - INTERVAL '2 days', NOW() - INTERVAL '1 day');

    -- Test grant_certificate_share RPC & >90 day rejection
    BEGIN
        PERFORM public.grant_certificate_share(v_share_active, v_cert_a, v_student_a, v_recruiter, NOW() + INTERVAL '91 days');
        RAISE EXCEPTION 'Share > 90 days should have been rejected';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM LIKE 'Share > 90%' THEN RAISE; END IF;
    END;

    RESET ROLE;
    PERFORM set_config('request.jwt.claim.sub', v_recruiter::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
    SET LOCAL ROLE authenticated;

    SELECT count(*) INTO v_count FROM public.certificates;
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'RLS FAILURE: Recruiter saw certificate through an expired share';
    END IF;

    -- ========================================================================
    -- 3G. AUTHENTICATED SUPER_ADMIN GOVERNANCE & AUDIT LOG VERIFICATION
    -- ========================================================================
    RESET ROLE;
    PERFORM set_config('request.jwt.claim.sub', v_super_admin::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
    SET LOCAL ROLE authenticated;

    UPDATE public.organizations SET approval_status = 'APPROVED' WHERE id = v_org_pending;
    UPDATE public.profiles SET role = 'ISSUER' WHERE id = v_student_b;

    SELECT count(*) INTO v_count
    FROM public.audit_logs
    WHERE actor_id = v_super_admin
      AND action IN ('ADMIN_ORGANIZATION_STATUS_CHANGE', 'ADMIN_PROFILE_ROLE_CHANGE');
    IF v_count <> 2 THEN
        RAISE EXCEPTION 'AUDIT FAILURE: Expected 2 SUPER_ADMIN governance audit logs, found %', v_count;
    END IF;

    RESET ROLE;
    PERFORM set_config('request.jwt.claim.sub', '', true);
    PERFORM set_config('request.jwt.claim.role', '', true);

    RAISE NOTICE 'PASS: All security, RLS, registration, storage, ledger, and SUPER_ADMIN audit assertions passed.';
END $$;

ROLLBACK;
