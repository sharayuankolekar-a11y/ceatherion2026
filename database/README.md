# CERTISHIELD — Supabase PostgreSQL Database Layer

This directory contains the complete Supabase PostgreSQL schema, indexes, Row Level Security (RLS) policies, atomic database RPCs, private storage configuration, and validation suite for **CERTISHIELD (HST-15)**.

It is reconciled against [docs/BACKEND_DATABASE_CONTRACT.md](../docs/BACKEND_DATABASE_CONTRACT.md), [docs/supabase-integration/2026-12-backend-functions.sql](../docs/supabase-integration/2026-12-backend-functions.sql), and Suhas's Express backend under `server/src/`.

---

## 1. Migration Execution Order

Apply the numbered SQL migrations sequentially on a clean staging/production Supabase project:

1. [`migrations/001_initial_schema.sql`](migrations/001_initial_schema.sql) — `pgcrypto` extension and all 13 core tables with UUID PKs, foreign keys (`ON DELETE RESTRICT` on immutable histories), and baseline checks.
2. [`migrations/002_indexes_and_constraints.sql`](migrations/002_indexes_and_constraints.sql) — Contract indexes, partial unique active indexes (`organization_members`, `certificate_shares`), and `blockchain_records` genesis/event integrity constraints.
3. [`migrations/003_security_and_rls.sql`](migrations/003_security_and_rls.sql) — Non-recursive `SECURITY DEFINER` authorization helpers, `handle_new_user()` and privilege-escalation/immutability triggers, RLS activation on all 13 tables, and role-scoped policies.
4. [`migrations/004_database_functions.sql`](migrations/004_database_functions.sql) — `certishield_canonical_jsonb()`, `append_ledger_block()`, `grant_certificate_share()`, `rotate_issuer_key()`, and atomic `register_organization()`.
5. [`migrations/005_storage_policies.sql`](migrations/005_storage_policies.sql) — Private `certificates-private` PDF bucket (`public = false`, 10 MB limit), read-only `storage.objects` RLS verification, and authorized `SELECT` policy.

---

## 2. Database Architecture & 13 Tables

| Table | Purpose | Key Relationships & Deletion Behavior |
|---|---|---|
| `profiles` | User identity & trusted RBAC role (`STUDENT`, `ISSUER`, `RECRUITER`, `SUPER_ADMIN`) | `id` FK → `auth.users(id)` (`ON DELETE CASCADE`) |
| `organizations` | Issuing institutions; **`organizations.id` is the issuer identity** | `status` (`ACTIVE`/`INACTIVE`/`SUSPENDED`), `approval_status` (`PENDING`/`APPROVED`/`REJECTED`/`SUSPENDED`) |
| `organization_members` | Links `profiles.id` to `organizations.id` (`OWNER`, `ADMIN`, `ISSUER`) | Both FKs `ON DELETE RESTRICT`; partial unique index prevents duplicate `ACTIVE` memberships |
| `issuer_keys` | Ed25519 public verification keys (`id text PK`); rejects private key PEMs | `issuer_id` → `organizations.id`, `created_by` → `profiles.id` (`ON DELETE RESTRICT`) |
| `certificates` | Certificate metadata, SHA-256 digest, opaque UUID `.pdf` `storage_key` | `owner_id` → `profiles.id`, `issuer_id` → `organizations.id`, `created_by` → `profiles.id` (`ON DELETE RESTRICT`) |
| `certificate_hashes` | Normalized SHA-256 registry linked to certificates | `certificate_id` → `certificates.id` (`ON DELETE RESTRICT`) |
| `document_content_fingerprints` | Unique `(text_fingerprint, certificate_id)` SHA-256 hashes (never raw PDF text) | `certificate_id` → `certificates.id` (`ON DELETE RESTRICT`) |
| `signature_records` | Historical Ed25519 signatures + `signed_payload` JSONB + payload hash | `certificate_id` → `certificates.id`, `issuer_key_id` → `issuer_keys.id` (`ON DELETE RESTRICT`) |
| `certificate_shares` | Time-bounded (≤ 90 days) & revocable student-to-recruiter sharing grants | `certificate_id` → `certificates.id`, `owner_id` & `shared_with` → `profiles.id` (`ON DELETE RESTRICT`) |
| `verification_records` | Persistent verification outcomes (`jsonb` report) | Nullable `certificate_id` (`ON DELETE SET NULL`), `actor_id` (`ON DELETE SET NULL`) |
| `blockchain_records` | Hash-linked tamper-evident ledger & Genesis block (`block_index = 0`) | `certificate_id` → `certificates.id`, `issuer_id` → `organizations.id` (`ON DELETE RESTRICT`) |
| `certificate_revocations` | Revocation audit trail with `issuer_id`, `reason`, and `created_by` | `certificate_id`, `issuer_id`, `created_by` (`ON DELETE RESTRICT`) |
| `audit_logs` | Append-only security event log (`SUCCESS` / `FAILURE`) | Nullable `actor_id` (`ON DELETE SET NULL`); `UPDATE`/`DELETE` revoked from app roles |

---

## 3. Organization Registration & Issuer Authorization Model

- **Issuer identity is always `organizations.id`**, never a user's `auth.uid()`.
- **Atomic Registration (`public.register_organization(p_name, p_owner_profile_id)`):**
  - Direct client `INSERT` into `organizations` is restricted to `SUPER_ADMIN` so non-admin callers cannot orphan an organization without an owner.
  - Authenticated `ISSUER`/`SUPER_ADMIN` callers (or `service_role` supplying `p_owner_profile_id`) invoke `public.register_organization()`, which atomically inserts the organization (`status = 'ACTIVE'`, `approval_status = 'PENDING'`), inserts the caller's initial `OWNER` membership (`status = 'ACTIVE'`), and records `ORGANIZATION_REGISTERED` in `audit_logs`.
  - Authenticated callers cannot pass another user's UUID in `p_owner_profile_id`; `STUDENT` and `RECRUITER` callers are rejected; direct client-side `INSERT` as `OWNER` into `organization_members` remains blocked unless already an active `OWNER` of an approved org.
- **Approval Gate:** Operations (`REGISTER_KEY`, `ROTATE_KEY`, `REVOKE_KEY`, `SIGN`, `REVOKE_CERTIFICATE`, `REISSUE`) require **both**:
  1. `organization_members.status = 'ACTIVE'` with an allowed role (`OWNER`/`ADMIN` for keys, revocation, reissuance, and signing; `ISSUER` for key read and signing).
  2. `organizations.status = 'ACTIVE'` **AND** `organizations.approval_status = 'APPROVED'`.
- **Anti-Escalation:** `ADMIN` members cannot grant, transfer, demote, or revoke `OWNER` rows (`guard_organization_member_changes()` + RLS). `trg_prevent_non_admin_org_approval` and `trg_prevent_profile_role_escalation` block self-approval and self-role-promotion and log `SUPER_ADMIN` changes to `audit_logs`.

---

## 4. Student, Recruiter, RLS & Trigger Protections

- **No RLS Recursion:** Cross-table predicates (`current_profile_role`, `is_super_admin`, `is_active_org_member`, `is_org_member_any_status`, `is_recruiter_profile`, `has_active_share`, `can_read_certificate`) run inside `SECURITY DEFINER` functions with `SET search_path = public, pg_temp`.
- **Safe Caller Detection (`is_service_role_or_direct_admin()`):** Never uses `current_user` inside `SECURITY DEFINER` triggers. Uses `request.jwt.claim.role` when that setting is present (including an explicitly cleared value), and falls back to the role in `request.jwt.claims` only when the direct setting is absent. This prevents stale claims JSON from preserving a prior `service_role` context after a SQL test switches to `authenticated`. Direct SQL Editor access is recognized through `session_user IN ('postgres', 'supabase_admin')` only when role and user JWT claims are absent.
- **Students:** Read their own certificates; insert only unissued, unsigned `ACTIVE` rows (`owner_id = auth.uid()`); grant ≤90-day shares to `RECRUITER` profiles using the boolean-only `is_recruiter_profile()` helper (never exposing `profiles` rows); revoke own unrevoked shares without altering `expires_at` or `shared_with` (`guard_certificate_share_immutability()`).
- **Recruiters:** Access only certificates (and linked hashes/signatures/ledger/revocations) with an active share where `shared_with = auth.uid()`, `revoked_at IS NULL`, and `expires_at > NOW()`.
- **Certificate Immutability (`guard_certificate_immutable_fields()`):** Non-service callers cannot modify `id`, `owner_id`, `sha256`, `storage_key`, `created_at`, `signature`, or `metadata` (including during initial `issuer_id` assignment), cannot reassign `issuer_id` once set, cannot un-revoke a `REVOKED` certificate, and cannot reissue unless `prev.status = 'REVOKED'` with matching `issuer_id` and `owner_id`. `signature_records` rejects new signatures on `REVOKED` certificates.
- **Audit Logs & Ledger:** `UPDATE`/`DELETE` revoked on `audit_logs` and `INSERT`/`UPDATE`/`DELETE` revoked on `blockchain_records` for `PUBLIC`, `anon`, and `authenticated`.

---

## 5. Private Storage Rules (`certificates-private`)

- Private bucket (`public = false`), `application/pdf` only, 10 MB max size.
- Object keys are flat server-generated `<uuid>.pdf` strings (`storage.objects.name = certificates.storage_key`).
- Migration `005` verifies `storage.objects` has RLS enabled via a read-only `pg_class` check without executing `ALTER TABLE storage.objects`, preventing `42501` ownership errors in Supabase SQL Editor.
- `SELECT` on `storage.objects` is restricted via `public.can_read_certificate(c.id)`. Direct client `INSERT`/`UPDATE`/`DELETE` policies are omitted so PDF validation, hashing, and storage writes occur exclusively via Suhas's backend (`service_role`).

---

## 6. RPC Functions & Privileges

| Function | Execution Granted To | Purpose |
|---|---|---|
| `certishield_canonical_jsonb(jsonb)` | `service_role` | Deterministic JSONB serialization (`ORDER BY key COLLATE "C"`) matching JS `canonicalLedgerSerialization()`. |
| `append_ledger_block(jsonb)` | `service_role` | Transaction-locked (`pg_advisory_xact_lock`) atomic Genesis / sequential block append with canonical SHA-256 verification. |
| `grant_certificate_share(...)` | `service_role` | Atomically revokes any active prior grant for `(certificate_id, shared_with)` and inserts a ≤90-day `RECRUITER` share. |
| `rotate_issuer_key(...)` | `service_role` | Verifies active `OWNER`/`ADMIN` in an approved active org, revokes active keys, and registers the new `Ed25519` key atomically. |
| `register_organization(...)` | `authenticated`, `service_role` | Atomically creates a `PENDING` organization, assigns initial `ACTIVE` `OWNER`, and writes `ORGANIZATION_REGISTERED` audit log. |

All functions in `003` and `004` revoke `EXECUTE` from `PUBLIC` and `anon` and use fixed `SET search_path`.

---

## 7. Ledger Behavior & Event-Specific `issuer_id` Nullability

1. Acquires `pg_advisory_xact_lock(hashtextextended('certishield-ledger', 0))` and locks the head block `FOR UPDATE`.
2. Empty ledger accepts only the fixed Genesis block (`block_index = 0`, `id = 00000000-0000-0000-0000-000000000000`, `transaction_id = 'GENESIS'`, `certificate_id IS NULL`, `issuer_id IS NULL`, zero fingerprint/previous hash).
3. Subsequent blocks require `block_index = head.block_index + 1` and `previous_hash = head.block_hash` (raising `ledger head changed` otherwise), non-null `certificate_id`, normalized lowercase UUIDs (`lower(...::text)`), and matching canonical SHA-256 `block_hash`.
4. **`issuer_id` nullability by `event_type`:**
   - `GENESIS`: `certificate_id` and `issuer_id` must be `NULL`.
   - `CERTIFICATE_REGISTERED` & `CERTIFICATE_VERIFIED`: `certificate_id` must be non-null; `issuer_id` may be `NULL` (student PDF upload or unverified verification) or non-null when issuer-attributed.
   - `SIGNATURE_VERIFIED`, `CERTIFICATE_REVOKED`, `CERTIFICATE_REISSUED`: both `certificate_id` and `issuer_id` must be non-null.

---

## 8. Backend Integration Requirements (For Suhas)

Confirm these environment variables in `server/.env` once staging schema validation passes:

```env
SUPABASE_URL=https://<project-ref>.supabase.co
SUPABASE_ANON_KEY=<supabase-anon-key>
SUPABASE_SERVICE_ROLE_KEY=<supabase-service-role-key>
SUPABASE_STORAGE_BUCKET=certificates-private
ISSUER_ORG_SCHEMA_CONFIRMED=true
ORG_MEMBERSHIP_PROFILE_COLUMN=profile_id
ORG_MEMBERSHIP_ORG_COLUMN=organization_id
ORG_MEMBERSHIP_STATUS_COLUMN=status
ORG_MEMBERSHIP_ROLE_COLUMN=role
ORG_MEMBERSHIP_ACTIVE_VALUE=ACTIVE
ORG_STATUS_COLUMN=status
ORG_STATUS_ACTIVE_VALUE=ACTIVE
ORG_APPROVAL_STATUS_COLUMN=approval_status
ORG_APPROVAL_APPROVED_VALUE=APPROVED
# Enable LEDGER_MODE=supabase ONLY after concurrency tests pass on staging
LEDGER_MODE=local
```

### Required / Recommended Backend Integration Tasks (`server/src/`)
1. **`server/src/repositories/shares.ts` (`SupabaseShareRepository.grant`):** Currently calls `supabase.rpc('grant_certificate_share', ...)` only when `env.NODE_ENV === 'production'` (lines 31–35), falling back to raw `INSERT` in `development`/`test` (which fails on `uq_certificate_shares_one_active_pair` if re-sharing without manual revoke). Update `SupabaseShareRepository.grant` to call `grant_certificate_share` RPC in **all** environments when `supabase` is active.
2. **Organization registration & approval endpoints (`server/src/repositories/organizations.ts`, `server/src/routes/issuer.routes.ts`):** Add an organization registration route calling `supabase.rpc('register_organization', { p_name, p_owner_profile_id: req.user!.id })` (and a `SUPER_ADMIN` approval endpoint updating `organizations.approval_status`).
3. **`certificate_hashes` & `verification_records` persistence (`server/src/routes/certificate.routes.ts`, `server/src/routes/verification.routes.ts`):** Add repository inserts into `certificate_hashes` upon upload/reissue and `verification_records` upon `POST /api/verification/:id`.
4. **Retention vs `DELETE /api/certificates/:id` (`server/src/routes/certificate.routes.ts` line 45, `server/src/repositories/certificates.ts` line 29):** Because `blockchain_records`, `signature_records`, and `certificate_revocations` enforce `ON DELETE RESTRICT`, `certificateRepository.remove(id)` will fail once a certificate has ledger/signature/revocation rows. Disable or restrict `DELETE /api/certificates/:id` to unanchored drafts (or return `409 Conflict` when historical records exist).
5. **Atomic revocation/reissue reconciliation (`server/src/routes/issuer.routes.ts` lines 110–142):** Currently executes separate calls for `certificates.setStatus`, `ledgerRepository.add`, `certificate_revocations` insert, and `createAuditLog`. Consider wrapping in a dedicated transactional RPC before production launch.

---

## 9. Ledger Concurrency Test Plan (For Suhas's Backend)

Before switching `LEDGER_MODE=supabase` on staging:
1. Ensure `blockchain_records` is empty (or contains a valid Genesis + chain) and `ISSUER_ORG_SCHEMA_CONFIRMED=true`.
2. Launch `N = 10` concurrent `Promise.all` calls to `SupabaseLedgerRepository.add()` (mixing `CERTIFICATE_REGISTERED`, `SIGNATURE_VERIFIED`, and `CERTIFICATE_REVOKED` events for seeded certificates).
3. Verify:
   - All 10 calls succeed (retries triggered by `ledger head changed` resolve cleanly within the 4-attempt loop in `ledger.ts` line 245, or raise cleanly if retries are bumped for high contention).
   - `SELECT block_index, previous_hash, block_hash FROM public.blockchain_records ORDER BY block_index` produces strictly contiguous `0, 1, ..., 10` with zero gaps, zero duplicate `block_index`, zero duplicate `transaction_id`, and `block_hash[i-1] = previous_hash[i]`.
   - `GET /api/blockchain/verify` returns `{ valid: true, checkedBlocks: 11 }`.

---

## 10. Migration Execution, Failure Recovery & Staging Deployment Checklist

### Recovery Considerations If a Migration Fails
- **Transactional Rollback:** Run each migration file inside Supabase SQL Editor (single statement/script execution). If `001`, `002`, `003`, or `004` fails midway, wrap or re-run in a clean staging database, or inspect `pg_tables` / `pg_proc` to verify partial objects.
- **Idempotency:** `001` uses `CREATE TABLE IF NOT EXISTS`; `002` uses `CREATE INDEX IF NOT EXISTS` and `DROP CONSTRAINT IF EXISTS ... ADD CONSTRAINT`; `003` and `004` use `CREATE OR REPLACE FUNCTION`, `DROP TRIGGER IF EXISTS`, and `DROP POLICY IF EXISTS`; `005` uses `ON CONFLICT (id) DO UPDATE` and `DROP POLICY IF EXISTS`.
- **Clean Staging Reset (Staging Only — Never Production):** On a disposable staging database only, drop `public` application tables in reverse dependency order (`audit_logs`, `certificate_revocations`, `blockchain_records`, `verification_records`, `certificate_shares`, `signature_records`, `document_content_fingerprints`, `certificate_hashes`, `certificates`, `issuer_keys`, `organization_members`, `organizations`, `profiles`) before re-running `001`–`005`.

### 12-Step Staging Deployment Checklist
1. [ ] Confirm the target Supabase project is **staging** (not production) and verify backup/snapshot exists.
2. [ ] Verify `extensions` schema and `pgcrypto` extension availability.
3. [ ] Execute `database/migrations/001_initial_schema.sql` through `005_storage_policies.sql` in exact numeric order in Supabase SQL Editor.
4. [ ] Verify all 13 tables, indexes, constraints, triggers, 5 RPCs (`register_organization`, `append_ledger_block`, `grant_certificate_share`, `rotate_issuer_key`, `certishield_canonical_jsonb`), and private bucket `certificates-private` exist.
5. [ ] Execute [`database/tests/validate_schema_and_rls.sql`](tests/validate_schema_and_rls.sql) (inside `BEGIN; ... ROLLBACK;`) and confirm all assertions pass (`PASS:` notices, 0 errors).
6. [ ] Perform live authenticated JWT tests via Supabase client/API for `STUDENT`, `ISSUER` (`OWNER`/`ADMIN`/`ISSUER`), `RECRUITER`, and `SUPER_ADMIN`.
7. [ ] Test `certificates-private` upload via backend (`service_role`) and authorized/unauthorized reads via signed URLs or storage RLS.
8. [ ] Test `register_organization()` -> `PENDING` -> `SUPER_ADMIN` approval -> `audit_logs` verification.
9. [ ] Test end-to-end certificate upload, Ed25519 signing, verification, revocation, and reissue against staging backend.
10. [ ] Run the 10-way `SupabaseLedgerRepository.add()` ledger concurrency test and `GET /api/blockchain/verify`.
11. [ ] Confirm all backend integration fixes (`shares.ts` non-prod RPC, `certificate_hashes`/`verification_records` persistence, retention handling) are deployed on staging.
12. [ ] Only after steps 1–11 pass completely, enable `LEDGER_MODE=supabase` on staging (do not auto-enable in production without separate sign-off).
