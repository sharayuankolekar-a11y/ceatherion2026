-- ============================================================================
-- CERTISHIELD Migration 003: Security Triggers, Helper Functions, and RLS
-- Target: Supabase PostgreSQL
-- Security Principles:
--   1. Enable RLS on all 13 application tables.
--   2. Never trust frontend-supplied role claims; resolve role from public.profiles.
--   3. Never use current_user inside SECURITY DEFINER functions to identify callers.
--   4. Check issuer authorization via organization_members + approved/active orgs.
--   5. Prevent RLS recursion via SECURITY DEFINER helpers with fixed search_path.
--   6. Keep audit_logs append-only and blockchain_records RPC-only.
-- ============================================================================

-- ============================================================================
-- 1. TRUSTED HELPER FUNCTIONS (SECURITY DEFINER, NON-RECURSIVE)
-- ============================================================================

CREATE OR REPLACE FUNCTION public.current_profile_role()
RETURNS TEXT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT role FROM public.profiles WHERE id = auth.uid();
$$;

CREATE OR REPLACE FUNCTION public.is_super_admin()
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.profiles
        WHERE id = auth.uid()
          AND role = 'SUPER_ADMIN'
    );
$$;

-- Verifies whether the current database call originates from Supabase service_role
-- (via auth.role() / JWT claim) or a direct administrative SQL session (without a client JWT).
-- Deliberately uses session_user (never current_user) so SECURITY DEFINER ownership
-- cannot mask an ordinary authenticated caller.
CREATE OR REPLACE FUNCTION public.is_service_role_or_direct_admin()
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_jwt_role TEXT;
    v_explicit_jwt_role TEXT;
BEGIN
    v_explicit_jwt_role := current_setting('request.jwt.claim.role', true);
    IF v_explicit_jwt_role IS NOT NULL THEN
        -- An explicitly blank role means the test/maintenance context cleared it;
        -- do not fall back to potentially stale claims JSON.
        v_jwt_role := NULLIF(v_explicit_jwt_role, '');
    ELSE
        v_jwt_role := NULLIF(
            NULLIF(current_setting('request.jwt.claims', true), '')::jsonb ->> 'role',
            ''
        );
    END IF;

    -- Prefer the explicit PostgREST role GUC when present. auth.role() reads the
    -- claims JSON and can remain stale in SQL validation/session contexts after
    -- request.jwt.claim.role has been changed. Treating either source as
    -- authoritative lets a stale service_role claim bypass client protections.
    IF v_jwt_role = 'service_role' THEN
        RETURN TRUE;
    END IF;

    -- Direct administrative SQL session (SQL Editor / psql) with no client JWT context
    IF v_jwt_role IS NULL
       AND auth.uid() IS NULL
       AND session_user IN ('postgres', 'supabase_admin') THEN
        RETURN TRUE;
    END IF;

    RETURN FALSE;
END;
$$;

-- Checks active organization membership in an ACTIVE and APPROVED organization.
-- Never compares issuer_id directly against auth.uid().
CREATE OR REPLACE FUNCTION public.is_active_org_member(
    p_org_id UUID,
    p_allowed_roles TEXT[] DEFAULT ARRAY['OWNER', 'ADMIN', 'ISSUER']
)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.organization_members om
        JOIN public.organizations o ON o.id = om.organization_id
        JOIN public.profiles p ON p.id = om.profile_id
        WHERE om.organization_id = p_org_id
          AND om.profile_id = auth.uid()
          AND om.status = 'ACTIVE'
          AND om.role = ANY (p_allowed_roles)
          AND o.status = 'ACTIVE'
          AND o.approval_status = 'APPROVED'
          AND p.role IN ('ISSUER', 'SUPER_ADMIN')
    );
$$;

-- Allows members to view their own organization row (including pending/suspended status).
CREATE OR REPLACE FUNCTION public.is_org_member_any_status(p_org_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.organization_members om
        WHERE om.organization_id = p_org_id
          AND om.profile_id = auth.uid()
          AND om.status IN ('ACTIVE', 'PENDING')
    );
$$;

-- Narrowly scoped recruiter role validation for certificate sharing.
-- Returns only a boolean so student callers never gain SELECT access to other profiles.
CREATE OR REPLACE FUNCTION public.is_recruiter_profile(p_profile_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.profiles
        WHERE id = p_profile_id
          AND role = 'RECRUITER'
    );
$$;

-- Checks whether the current recruiter holds an unrevoked, unexpired share.
CREATE OR REPLACE FUNCTION public.has_active_share(p_certificate_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.certificate_shares cs
        JOIN public.profiles p ON p.id = auth.uid()
        WHERE cs.certificate_id = p_certificate_id
          AND cs.shared_with = auth.uid()
          AND cs.revoked_at IS NULL
          AND cs.expires_at > NOW()
          AND p.role = 'RECRUITER'
    );
$$;

-- Centralized read authorization check for certificate-linked tables.
CREATE OR REPLACE FUNCTION public.can_read_certificate(p_certificate_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.certificates c
        WHERE c.id = p_certificate_id
          AND (
              public.is_super_admin()
              OR c.owner_id = auth.uid()
              OR (
                  c.issuer_id IS NOT NULL
                  AND public.is_active_org_member(c.issuer_id, ARRAY['OWNER', 'ADMIN', 'ISSUER'])
              )
              OR public.has_active_share(c.id)
          )
    );
$$;

REVOKE ALL ON FUNCTION public.current_profile_role() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.is_super_admin() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.is_service_role_or_direct_admin() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.is_active_org_member(UUID, TEXT[]) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.is_org_member_any_status(UUID) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.is_recruiter_profile(UUID) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.has_active_share(UUID) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.can_read_certificate(UUID) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.current_profile_role() TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.is_super_admin() TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.is_service_role_or_direct_admin() TO service_role;
GRANT EXECUTE ON FUNCTION public.is_active_org_member(UUID, TEXT[]) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.is_org_member_any_status(UUID) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.is_recruiter_profile(UUID) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.has_active_share(UUID) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.can_read_certificate(UUID) TO authenticated, service_role;

-- ============================================================================
-- 2. AUTHENTICATION, ROLE-ESCALATION & IMMUTABILITY TRIGGERS
-- ============================================================================

-- Automatically provisions a STUDENT profile when a user registers via Supabase Auth.
-- Never trusts frontend user metadata to assign ISSUER, RECRUITER, or SUPER_ADMIN.
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    INSERT INTO public.profiles (id, role, created_at)
    VALUES (NEW.id, 'STUDENT', NOW())
    ON CONFLICT (id) DO NOTHING;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.handle_new_user() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
    AFTER INSERT ON auth.users
    FOR EACH ROW
    EXECUTE FUNCTION public.handle_new_user();

-- Blocks ordinary users from modifying profiles.role (prevents self-promotion to SUPER_ADMIN/ISSUER).
CREATE OR REPLACE FUNCTION public.prevent_profile_role_escalation()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF NEW.role IS DISTINCT FROM OLD.role THEN
        IF public.is_service_role_or_direct_admin() OR public.is_super_admin() THEN
            INSERT INTO public.audit_logs (actor_id, action, target_id, outcome, metadata)
            VALUES (
                auth.uid(),
                'ADMIN_PROFILE_ROLE_CHANGE',
                NEW.id::text,
                'SUCCESS',
                jsonb_build_object('previous_role', OLD.role, 'new_role', NEW.role)
            );
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'Unauthorized attempt to modify profile role';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.prevent_profile_role_escalation() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_prevent_profile_role_escalation ON public.profiles;
CREATE TRIGGER trg_prevent_profile_role_escalation
    BEFORE UPDATE ON public.profiles
    FOR EACH ROW
    EXECUTE FUNCTION public.prevent_profile_role_escalation();

-- Blocks non-admin callers from changing organization approval_status or status.
CREATE OR REPLACE FUNCTION public.prevent_non_admin_org_approval()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF NEW.approval_status IS DISTINCT FROM OLD.approval_status
       OR NEW.status IS DISTINCT FROM OLD.status THEN
        IF public.is_service_role_or_direct_admin() OR public.is_super_admin() THEN
            INSERT INTO public.audit_logs (actor_id, action, target_id, outcome, metadata)
            VALUES (
                auth.uid(),
                'ADMIN_ORGANIZATION_STATUS_CHANGE',
                NEW.id::text,
                'SUCCESS',
                jsonb_build_object(
                    'previous_status', OLD.status,
                    'new_status', NEW.status,
                    'previous_approval_status', OLD.approval_status,
                    'new_approval_status', NEW.approval_status
                )
            );
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'Only SUPER_ADMIN or trusted backend service may modify organization status or approval_status';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.prevent_non_admin_org_approval() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_prevent_non_admin_org_approval ON public.organizations;
CREATE TRIGGER trg_prevent_non_admin_org_approval
    BEFORE UPDATE ON public.organizations
    FOR EACH ROW
    EXECUTE FUNCTION public.prevent_non_admin_org_approval();

-- Protects immutable certificate fields and enforces lifecycle state transitions
-- for all non-service-role / non-direct-admin callers.
CREATE OR REPLACE FUNCTION public.guard_certificate_immutable_fields()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF public.is_service_role_or_direct_admin() THEN
        RETURN NEW;
    END IF;

    -- Core immutable identity/cryptographic/metadata fields cannot be modified by clients/issuers,
    -- including during initial issuer assignment.
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.owner_id IS DISTINCT FROM OLD.owner_id
       OR NEW.sha256 IS DISTINCT FROM OLD.sha256
       OR NEW.storage_key IS DISTINCT FROM OLD.storage_key
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.signature IS DISTINCT FROM OLD.signature
       OR NEW.metadata IS DISTINCT FROM OLD.metadata THEN
        RAISE EXCEPTION 'Immutable certificate fields cannot be modified';
    END IF;

    -- Once issuer_id is assigned, issuer identity can never be changed or cleared
    IF OLD.issuer_id IS NOT NULL AND NEW.issuer_id IS DISTINCT FROM OLD.issuer_id THEN
        RAISE EXCEPTION 'Certificate issuer_id cannot be reassigned once established';
    END IF;

    -- Initial issuer assignment (when OLD.issuer_id IS NULL) must assign a valid NEW.issuer_id
    -- from an active member of NEW.issuer_id in an approved, active organization, and stay ACTIVE
    IF OLD.issuer_id IS NULL THEN
        IF NEW.issuer_id IS NULL THEN
            RAISE EXCEPTION 'Unassigned certificate cannot be updated without valid issuer assignment';
        END IF;
        IF NOT (
            public.is_super_admin()
            OR public.is_active_org_member(NEW.issuer_id, ARRAY['OWNER', 'ADMIN', 'ISSUER'])
        ) THEN
            RAISE EXCEPTION 'Unauthorized issuer assignment on certificate';
        END IF;
        IF OLD.status <> 'ACTIVE' OR NEW.status <> 'ACTIVE' THEN
            RAISE EXCEPTION 'Newly assigned certificate must remain ACTIVE';
        END IF;
        IF NEW.created_by IS DISTINCT FROM OLD.created_by AND NEW.created_by IS DISTINCT FROM auth.uid() THEN
            RAISE EXCEPTION 'created_by must match authenticated actor';
        END IF;
    ELSIF NEW.created_by IS DISTINCT FROM OLD.created_by THEN
        RAISE EXCEPTION 'Certificate created_by cannot be modified';
    END IF;

    -- Revoked certificates cannot be un-revoked by authenticated clients
    IF OLD.status = 'REVOKED' AND NEW.status IS DISTINCT FROM 'REVOKED' THEN
        RAISE EXCEPTION 'Revoked certificate status cannot be reverted';
    END IF;

    -- Transitioning ACTIVE -> REVOKED requires an existing issuer and OWNER/ADMIN authority
    IF NEW.status = 'REVOKED' AND OLD.status IS DISTINCT FROM 'REVOKED' THEN
        IF OLD.issuer_id IS NULL THEN
            RAISE EXCEPTION 'Unissued certificate cannot be revoked';
        END IF;
        IF NOT (
            public.is_super_admin()
            OR public.is_active_org_member(OLD.issuer_id, ARRAY['OWNER', 'ADMIN'])
        ) THEN
            RAISE EXCEPTION 'Only organization OWNER/ADMIN or SUPER_ADMIN may revoke certificates';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.guard_certificate_immutable_fields() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_guard_certificate_immutable_fields ON public.certificates;
CREATE TRIGGER trg_guard_certificate_immutable_fields
    BEFORE UPDATE ON public.certificates
    FOR EACH ROW
    EXECUTE FUNCTION public.guard_certificate_immutable_fields();

-- Prevents students from rewriting historical share metadata during revocation
CREATE OR REPLACE FUNCTION public.guard_certificate_share_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF public.is_service_role_or_direct_admin() OR public.is_super_admin() THEN
        RETURN NEW;
    END IF;

    IF NEW.certificate_id IS DISTINCT FROM OLD.certificate_id
       OR NEW.owner_id IS DISTINCT FROM OLD.owner_id
       OR NEW.shared_with IS DISTINCT FROM OLD.shared_with
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
        RAISE EXCEPTION 'Immutable certificate share fields cannot be modified';
    END IF;

    IF OLD.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'Already revoked share cannot be modified';
    END IF;

    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.guard_certificate_share_immutability() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_guard_certificate_share_immutability ON public.certificate_shares;
CREATE TRIGGER trg_guard_certificate_share_immutability
    BEFORE UPDATE ON public.certificate_shares
    FOR EACH ROW
    EXECUTE FUNCTION public.guard_certificate_share_immutability();

-- Protects immutable issuer key identity/material fields on key status updates
CREATE OR REPLACE FUNCTION public.guard_issuer_key_immutable_fields()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF public.is_service_role_or_direct_admin() OR public.is_super_admin() THEN
        RETURN NEW;
    END IF;

    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.issuer_id IS DISTINCT FROM OLD.issuer_id
       OR NEW.created_by IS DISTINCT FROM OLD.created_by
       OR NEW.public_key IS DISTINCT FROM OLD.public_key
       OR NEW.algorithm IS DISTINCT FROM OLD.algorithm
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'Immutable issuer key fields cannot be modified';
    END IF;

    IF OLD.status <> 'ACTIVE' AND NEW.status = 'ACTIVE' THEN
        RAISE EXCEPTION 'Revoked or disabled issuer key cannot be reactivated';
    END IF;

    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.guard_issuer_key_immutable_fields() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_guard_issuer_key_immutable_fields ON public.issuer_keys;
CREATE TRIGGER trg_guard_issuer_key_immutable_fields
    BEFORE UPDATE ON public.issuer_keys
    FOR EACH ROW
    EXECUTE FUNCTION public.guard_issuer_key_immutable_fields();

-- Prevents cross-organization membership tampering and blocks ADMIN from modifying or granting OWNER
CREATE OR REPLACE FUNCTION public.guard_organization_member_changes()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF public.is_service_role_or_direct_admin() OR public.is_super_admin() THEN
        RETURN NEW;
    END IF;

    -- Membership identity and creation timestamp cannot be transferred across orgs or profiles
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
       OR NEW.profile_id IS DISTINCT FROM OLD.profile_id
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'Organization membership identity fields cannot be modified';
    END IF;

    -- Only an active OWNER of this approved, active org may modify an OWNER row or grant OWNER
    IF OLD.role = 'OWNER' OR NEW.role = 'OWNER' THEN
        IF NOT public.is_active_org_member(OLD.organization_id, ARRAY['OWNER']) THEN
            RAISE EXCEPTION 'Only organization OWNER or SUPER_ADMIN may manage OWNER memberships';
        END IF;
    ELSIF NOT public.is_active_org_member(OLD.organization_id, ARRAY['OWNER', 'ADMIN']) THEN
        RAISE EXCEPTION 'Unauthorized organization membership update';
    END IF;

    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.guard_organization_member_changes() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_guard_organization_member_changes ON public.organization_members;
CREATE TRIGGER trg_guard_organization_member_changes
    BEFORE UPDATE ON public.organization_members
    FOR EACH ROW
    EXECUTE FUNCTION public.guard_organization_member_changes();

-- ============================================================================
-- 3. ENABLE ROW LEVEL SECURITY ON ALL 13 TABLES
-- ============================================================================

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organization_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.issuer_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.certificates ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.certificate_hashes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.document_content_fingerprints ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.signature_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.certificate_shares ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.verification_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.blockchain_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.certificate_revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;

-- ============================================================================
-- 4. TABLE-LEVEL PRIVILEGES FOR APPEND-ONLY & RPC-ONLY TABLES
-- ============================================================================

-- Audit logs: ordinary clients can only INSERT and SELECT (via RLS); never UPDATE/DELETE.
REVOKE UPDATE, DELETE ON public.audit_logs FROM PUBLIC, anon, authenticated;

-- Blockchain records: clients cannot INSERT, UPDATE, or DELETE directly.
-- Appends happen exclusively through public.append_ledger_block(jsonb).
REVOKE INSERT, UPDATE, DELETE ON public.blockchain_records FROM PUBLIC, anon, authenticated;

-- ============================================================================
-- 5. RLS POLICIES
-- ============================================================================

-- ---- PROFILES ----
DROP POLICY IF EXISTS profiles_select_own_or_admin ON public.profiles;
CREATE POLICY profiles_select_own_or_admin
    ON public.profiles FOR SELECT
    TO authenticated
    USING (id = auth.uid() OR public.is_super_admin());

DROP POLICY IF EXISTS profiles_update_admin_only ON public.profiles;
CREATE POLICY profiles_update_admin_only
    ON public.profiles FOR UPDATE
    TO authenticated
    USING (public.is_super_admin())
    WITH CHECK (public.is_super_admin());

-- ---- ORGANIZATIONS ----
-- Members can view their org; students/recruiters can view approved active org metadata
-- only for certificates they can read; SUPER_ADMIN can view all.
DROP POLICY IF EXISTS organizations_select_authorized ON public.organizations;
CREATE POLICY organizations_select_authorized
    ON public.organizations FOR SELECT
    TO authenticated
    USING (
        public.is_super_admin()
        OR public.is_org_member_any_status(id)
        OR (
            status = 'ACTIVE'
            AND approval_status = 'APPROVED'
            AND EXISTS (
                SELECT 1
                FROM public.certificates c
                WHERE c.issuer_id = organizations.id
                  AND (c.owner_id = auth.uid() OR public.has_active_share(c.id))
            )
        )
    );

-- Direct client INSERT into organizations is restricted to SUPER_ADMIN;
-- ISSUER accounts register organizations atomically via public.register_organization()
-- (or backend service_role), which creates the PENDING org and initial OWNER row together.
DROP POLICY IF EXISTS organizations_insert_pending ON public.organizations;
CREATE POLICY organizations_insert_pending
    ON public.organizations FOR INSERT
    TO authenticated
    WITH CHECK (
        public.is_super_admin()
        AND approval_status = 'PENDING'
        AND status = 'ACTIVE'
    );

-- Only SUPER_ADMIN (or service_role) can approve/suspend/rename organizations.
DROP POLICY IF EXISTS organizations_update_admin_only ON public.organizations;
CREATE POLICY organizations_update_admin_only
    ON public.organizations FOR UPDATE
    TO authenticated
    USING (public.is_super_admin())
    WITH CHECK (public.is_super_admin());

-- ---- ORGANIZATION_MEMBERS ----
DROP POLICY IF EXISTS organization_members_select_authorized ON public.organization_members;
CREATE POLICY organization_members_select_authorized
    ON public.organization_members FOR SELECT
    TO authenticated
    USING (
        profile_id = auth.uid()
        OR public.is_active_org_member(organization_id, ARRAY['OWNER', 'ADMIN'])
        OR public.is_super_admin()
    );

-- Only SUPER_ADMIN or org OWNER may grant OWNER role; ADMIN may grant ADMIN/ISSUER only.
DROP POLICY IF EXISTS organization_members_insert_owner_admin_or_super ON public.organization_members;
CREATE POLICY organization_members_insert_owner_admin_or_super
    ON public.organization_members FOR INSERT
    TO authenticated
    WITH CHECK (
        public.is_super_admin()
        OR (
            role = 'OWNER'
            AND public.is_active_org_member(organization_id, ARRAY['OWNER'])
        )
        OR (
            role IN ('ADMIN', 'ISSUER')
            AND public.is_active_org_member(organization_id, ARRAY['OWNER', 'ADMIN'])
        )
    );

DROP POLICY IF EXISTS organization_members_update_owner_admin_or_super ON public.organization_members;
CREATE POLICY organization_members_update_owner_admin_or_super
    ON public.organization_members FOR UPDATE
    TO authenticated
    USING (
        public.is_super_admin()
        OR (
            role = 'OWNER'
            AND public.is_active_org_member(organization_id, ARRAY['OWNER'])
        )
        OR (
            role IN ('ADMIN', 'ISSUER')
            AND public.is_active_org_member(organization_id, ARRAY['OWNER', 'ADMIN'])
        )
    )
    WITH CHECK (
        public.is_super_admin()
        OR (
            role = 'OWNER'
            AND public.is_active_org_member(organization_id, ARRAY['OWNER'])
        )
        OR (
            role IN ('ADMIN', 'ISSUER')
            AND public.is_active_org_member(organization_id, ARRAY['OWNER', 'ADMIN'])
        )
    );

-- ---- ISSUER_KEYS ----
-- Authorized org members (OWNER/ADMIN/ISSUER), SUPER_ADMIN, or users reading keys
-- for certificates they are permitted to verify.
DROP POLICY IF EXISTS issuer_keys_select_authorized ON public.issuer_keys;
CREATE POLICY issuer_keys_select_authorized
    ON public.issuer_keys FOR SELECT
    TO authenticated
    USING (
        public.is_super_admin()
        OR public.is_active_org_member(issuer_id, ARRAY['OWNER', 'ADMIN', 'ISSUER'])
        OR EXISTS (
            SELECT 1
            FROM public.signature_records sr
            WHERE sr.issuer_key_id = issuer_keys.id
              AND public.can_read_certificate(sr.certificate_id)
        )
    );

-- Only OWNER/ADMIN of an approved & active organization (or SUPER_ADMIN) can register/revoke keys.
DROP POLICY IF EXISTS issuer_keys_insert_owner_admin ON public.issuer_keys;
CREATE POLICY issuer_keys_insert_owner_admin
    ON public.issuer_keys FOR INSERT
    TO authenticated
    WITH CHECK (
        created_by = auth.uid()
        AND (
            public.is_super_admin()
            OR public.is_active_org_member(issuer_id, ARRAY['OWNER', 'ADMIN'])
        )
    );

DROP POLICY IF EXISTS issuer_keys_update_owner_admin ON public.issuer_keys;
CREATE POLICY issuer_keys_update_owner_admin
    ON public.issuer_keys FOR UPDATE
    TO authenticated
    USING (
        public.is_super_admin()
        OR public.is_active_org_member(issuer_id, ARRAY['OWNER', 'ADMIN'])
    )
    WITH CHECK (
        public.is_super_admin()
        OR public.is_active_org_member(issuer_id, ARRAY['OWNER', 'ADMIN'])
    );

-- ---- CERTIFICATES ----
DROP POLICY IF EXISTS certificates_select_authorized ON public.certificates;
CREATE POLICY certificates_select_authorized
    ON public.certificates FOR SELECT
    TO authenticated
    USING (public.can_read_certificate(id));

-- Students can create only their own unsigned, unissued, ACTIVE certificate records.
DROP POLICY IF EXISTS certificates_insert_student_own ON public.certificates;
CREATE POLICY certificates_insert_student_own
    ON public.certificates FOR INSERT
    TO authenticated
    WITH CHECK (
        owner_id = auth.uid()
        AND (created_by IS NULL OR created_by = auth.uid())
        AND public.current_profile_role() = 'STUDENT'
        AND issuer_id IS NULL
        AND signature IS NULL
        AND status = 'ACTIVE'
    );

-- Authorized OWNER/ADMIN may insert a replacement certificate during reissue of a REVOKED
-- certificate belonging to the same organization and owner (ISSUER role cannot reissue).
DROP POLICY IF EXISTS certificates_insert_issuer_reissue ON public.certificates;
CREATE POLICY certificates_insert_issuer_reissue
    ON public.certificates FOR INSERT
    TO authenticated
    WITH CHECK (
        created_by = auth.uid()
        AND issuer_id IS NOT NULL
        AND signature IS NULL
        AND status = 'ACTIVE'
        AND (
            public.is_super_admin()
            OR public.is_active_org_member(issuer_id, ARRAY['OWNER', 'ADMIN'])
        )
        AND metadata ? 'previousCertificateId'
        AND EXISTS (
            SELECT 1
            FROM public.certificates prev
            WHERE prev.id::text = (certificates.metadata ->> 'previousCertificateId')
              AND prev.issuer_id = certificates.issuer_id
              AND prev.owner_id = certificates.owner_id
              AND prev.status = 'REVOKED'
        )
    );

-- Approved active org OWNER/ADMIN/ISSUER (or SUPER_ADMIN) can update within strict trigger & role bounds:
-- ISSUER can assign initial issuer_id (when NULL) while keeping ACTIVE; only OWNER/ADMIN can set REVOKED.
DROP POLICY IF EXISTS certificates_update_authorized_issuer ON public.certificates;
CREATE POLICY certificates_update_authorized_issuer
    ON public.certificates FOR UPDATE
    TO authenticated
    USING (
        public.is_super_admin()
        OR (
            issuer_id IS NOT NULL
            AND public.is_active_org_member(issuer_id, ARRAY['OWNER', 'ADMIN', 'ISSUER'])
        )
        OR (
            issuer_id IS NULL
            AND status = 'ACTIVE'
            AND (
                public.is_super_admin()
                OR EXISTS (
                    SELECT 1
                    FROM public.organization_members om
                    JOIN public.organizations o ON o.id = om.organization_id
                    WHERE om.profile_id = auth.uid()
                      AND om.status = 'ACTIVE'
                      AND o.status = 'ACTIVE'
                      AND o.approval_status = 'APPROVED'
                      AND public.current_profile_role() IN ('ISSUER', 'SUPER_ADMIN')
                )
            )
        )
    )
    WITH CHECK (
        public.is_super_admin()
        OR (
            issuer_id IS NOT NULL
            AND (
                (status = 'ACTIVE' AND public.is_active_org_member(issuer_id, ARRAY['OWNER', 'ADMIN', 'ISSUER']))
                OR (status = 'REVOKED' AND public.is_active_org_member(issuer_id, ARRAY['OWNER', 'ADMIN']))
            )
        )
    );

-- ---- CERTIFICATE_HASHES ----
DROP POLICY IF EXISTS certificate_hashes_select_authorized ON public.certificate_hashes;
CREATE POLICY certificate_hashes_select_authorized
    ON public.certificate_hashes FOR SELECT
    TO authenticated
    USING (public.can_read_certificate(certificate_id));

-- ---- DOCUMENT_CONTENT_FINGERPRINTS ----
-- Never expose document fingerprints directly to ordinary clients; SUPER_ADMIN / backend only.
DROP POLICY IF EXISTS document_content_fingerprints_select_admin ON public.document_content_fingerprints;
CREATE POLICY document_content_fingerprints_select_admin
    ON public.document_content_fingerprints FOR SELECT
    TO authenticated
    USING (public.is_super_admin());

-- ---- SIGNATURE_RECORDS ----
DROP POLICY IF EXISTS signature_records_select_authorized ON public.signature_records;
CREATE POLICY signature_records_select_authorized
    ON public.signature_records FOR SELECT
    TO authenticated
    USING (public.can_read_certificate(certificate_id));

DROP POLICY IF EXISTS signature_records_insert_authorized_issuer ON public.signature_records;
CREATE POLICY signature_records_insert_authorized_issuer
    ON public.signature_records FOR INSERT
    TO authenticated
    WITH CHECK (
        public.is_super_admin()
        OR EXISTS (
            SELECT 1
            FROM public.certificates c
            JOIN public.issuer_keys ik ON ik.id = signature_records.issuer_key_id
            WHERE c.id = signature_records.certificate_id
              AND c.status = 'ACTIVE'
              AND c.issuer_id IS NOT NULL
              AND ik.issuer_id = c.issuer_id
              AND ik.status = 'ACTIVE'
              AND public.is_active_org_member(c.issuer_id, ARRAY['OWNER', 'ADMIN', 'ISSUER'])
        )
    );

-- ---- CERTIFICATE_SHARES ----
DROP POLICY IF EXISTS certificate_shares_select_authorized ON public.certificate_shares;
CREATE POLICY certificate_shares_select_authorized
    ON public.certificate_shares FOR SELECT
    TO authenticated
    USING (
        owner_id = auth.uid()
        OR (
            shared_with = auth.uid()
            AND revoked_at IS NULL
            AND expires_at > NOW()
            AND public.current_profile_role() = 'RECRUITER'
        )
        OR public.is_super_admin()
    );

-- Uses is_recruiter_profile() SECURITY DEFINER helper so students do not need SELECT on other profiles.
DROP POLICY IF EXISTS certificate_shares_insert_student_owner ON public.certificate_shares;
CREATE POLICY certificate_shares_insert_student_owner
    ON public.certificate_shares FOR INSERT
    TO authenticated
    WITH CHECK (
        owner_id = auth.uid()
        AND owner_id <> shared_with
        AND public.current_profile_role() = 'STUDENT'
        AND revoked_at IS NULL
        AND expires_at > NOW()
        AND expires_at <= NOW() + INTERVAL '90 days'
        AND EXISTS (
            SELECT 1 FROM public.certificates c
            WHERE c.id = certificate_shares.certificate_id
              AND c.owner_id = auth.uid()
        )
        AND public.is_recruiter_profile(certificate_shares.shared_with)
    );

DROP POLICY IF EXISTS certificate_shares_update_student_revoke ON public.certificate_shares;
CREATE POLICY certificate_shares_update_student_revoke
    ON public.certificate_shares FOR UPDATE
    TO authenticated
    USING (
        (owner_id = auth.uid() AND revoked_at IS NULL)
        OR public.is_super_admin()
    )
    WITH CHECK (
        public.is_super_admin()
        OR (owner_id = auth.uid() AND revoked_at IS NOT NULL)
    );

-- ---- VERIFICATION_RECORDS ----
DROP POLICY IF EXISTS verification_records_select_authorized ON public.verification_records;
CREATE POLICY verification_records_select_authorized
    ON public.verification_records FOR SELECT
    TO authenticated
    USING (
        public.is_super_admin()
        OR actor_id = auth.uid()
        OR (certificate_id IS NOT NULL AND public.can_read_certificate(certificate_id))
    );

-- ---- BLOCKCHAIN_RECORDS ----
-- Read-only for authorized certificate viewers and issuer org members; no client writes.
DROP POLICY IF EXISTS blockchain_records_select_authorized ON public.blockchain_records;
CREATE POLICY blockchain_records_select_authorized
    ON public.blockchain_records FOR SELECT
    TO authenticated
    USING (
        public.is_super_admin()
        OR event_type = 'GENESIS'
        OR (certificate_id IS NOT NULL AND public.can_read_certificate(certificate_id))
    );

-- ---- CERTIFICATE_REVOCATIONS ----
-- Requires created_by = auth.uid(), exact match between revocation issuer_id and
-- certificates.issuer_id, and active OWNER/ADMIN membership in that same organization.
DROP POLICY IF EXISTS certificate_revocations_select_authorized ON public.certificate_revocations;
CREATE POLICY certificate_revocations_select_authorized
    ON public.certificate_revocations FOR SELECT
    TO authenticated
    USING (public.can_read_certificate(certificate_id));

DROP POLICY IF EXISTS certificate_revocations_insert_owner_admin ON public.certificate_revocations;
CREATE POLICY certificate_revocations_insert_owner_admin
    ON public.certificate_revocations FOR INSERT
    TO authenticated
    WITH CHECK (
        created_by = auth.uid()
        AND EXISTS (
            SELECT 1
            FROM public.certificates c
            WHERE c.id = certificate_revocations.certificate_id
              AND c.issuer_id IS NOT NULL
              AND c.issuer_id = certificate_revocations.issuer_id
        )
        AND (
            public.is_super_admin()
            OR public.is_active_org_member(certificate_revocations.issuer_id, ARRAY['OWNER', 'ADMIN'])
        )
    );

-- ---- AUDIT_LOGS ----
-- Insert-only for authenticated application actors (must attribute actor_id = auth.uid());
-- No UPDATE or DELETE policies for ordinary users.
DROP POLICY IF EXISTS audit_logs_select_admin_only ON public.audit_logs;
CREATE POLICY audit_logs_select_admin_only
    ON public.audit_logs FOR SELECT
    TO authenticated
    USING (public.is_super_admin());

DROP POLICY IF EXISTS audit_logs_insert_authenticated_actor ON public.audit_logs;
CREATE POLICY audit_logs_insert_authenticated_actor
    ON public.audit_logs FOR INSERT
    TO authenticated
    WITH CHECK (actor_id = auth.uid());
