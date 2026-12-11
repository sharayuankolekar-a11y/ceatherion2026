# CERTISHIELD backend database contract

This is the backend integration contract for Shravya's Supabase schema. It is not a migration and does not prescribe database policy implementation. Confirm final column naming with the database owner before connecting production.

## Required entities

All IDs should be UUIDs unless an existing auth UUID is the primary key. Use `timestamptz` for all timestamps, `jsonb` for non-sensitive structured metadata, and foreign keys with deliberate deletion behavior. The API currently expects the names and columns below; repository mapping is the single place to adapt names.

| Table | Required columns and relationships |
|---|---|
| `profiles` | `id uuid PK references auth.users(id)`, `role text` constrained to STUDENT/ISSUER/RECRUITER/SUPER_ADMIN, `created_at timestamptz` |
| `organizations` | `id uuid PK`, `name text`, `status text`, `approval_status text`, `created_at timestamptz`; issuer identity is always this `id`. Runtime status values are configurable; proposed defaults are ACTIVE and APPROVED. |
| `organization_members` | `id uuid PK`, `organization_id uuid FK -> organizations.id`, `profile_id uuid FK -> profiles.id`, `status text`, `role text`, `created_at timestamptz`; active memberships use the configured status. Proposed role values: OWNER, ADMIN, ISSUER. Unique active `(organization_id, profile_id)` recommended. |
| `issuer_keys` | `id text PK` (key ID), `issuer_id uuid FK -> organizations.id`, `created_by uuid FK -> profiles.id`, `public_key text`, `algorithm text` (Ed25519), `status text` (ACTIVE/REVOKED/DISABLED), `created_at timestamptz`, `revoked_at timestamptz nullable` |
| `certificates` | `id uuid PK`, `owner_id uuid FK -> profiles.id`, `issuer_id uuid nullable FK -> organizations.id`, `created_by uuid nullable FK -> profiles.id`, `storage_key text UNIQUE`, `sha256 char(64)`, `signature text nullable`, `status text`, `created_at timestamptz`, `metadata jsonb` |
| `certificate_hashes` | `id uuid PK`, `certificate_id uuid FK -> certificates.id`, `sha256 char(64)`, `created_at timestamptz`; unique index on `sha256` if duplicate fingerprints are globally disallowed |
| `document_content_fingerprints` | `id uuid PK`, `certificate_id uuid FK -> certificates.id`, `text_fingerprint char(64)`, `created_at timestamptz`; unique index on `(text_fingerprint, certificate_id)`. Persist only normalized-text hashes, never extracted document text. |
| `signature_records` | `id uuid PK`, `certificate_id uuid FK`, `issuer_key_id text FK -> issuer_keys.id`, `signature text`, `signed_payload jsonb`, `signed_payload_hash char(64)`, `created_at timestamptz` |
| `certificate_shares` | `id uuid PK`, `certificate_id uuid FK`, `owner_id uuid FK`, `shared_with uuid FK -> profiles.id`, `created_at timestamptz`, `expires_at timestamptz NOT NULL`, `revoked_at timestamptz nullable`; unique active share per pair |
| `verification_records` | `id uuid PK`, `certificate_id uuid FK nullable`, `actor_id uuid FK nullable`, `result jsonb`, `created_at timestamptz` |
| `blockchain_records` | `id uuid PK` (block ID), `block_index bigint UNIQUE`, `transaction_id text UNIQUE` (`GENESIS` or UUID), `certificate_id uuid FK nullable` (null only for genesis), `fingerprint char(64)`, `issuer_id uuid nullable` (null for `GENESIS`; optional for `CERTIFICATE_REGISTERED` and `CERTIFICATE_VERIFIED`; required for issuer lifecycle events), `event_type text`, `timestamp timestamptz`, `previous_hash char(64)`, `block_hash char(64)`; each row is both the ledger block and its transaction record |
| `certificate_revocations` | `id uuid PK`, `certificate_id uuid FK`, `issuer_id uuid FK -> organizations.id`, `reason text nullable`, `revoked_at timestamptz`, `created_by uuid FK -> profiles.id` |
| `audit_logs` | `id uuid PK`, `actor_id uuid nullable FK -> profiles.id`, `action text`, `target_id text nullable`, `timestamp timestamptz`, `outcome text`, `metadata jsonb`; insert-only for app roles |

## Indexes

Add indexes for certificates `(owner_id, created_at desc)`, `(issuer_id, created_at desc)`, `sha256`, content fingerprints unique `(text_fingerprint, certificate_id)`, shares `(shared_with, certificate_id, revoked_at, expires_at)` plus a partial unique active `(certificate_id, shared_with)`, issuer keys `(issuer_id, status)`, verification records `(certificate_id, created_at desc)`, ledger unique `block_index`, unique `transaction_id`, and `(certificate_id, block_index)`, revocations `(certificate_id, revoked_at)`, and audit `(timestamp desc, actor_id)`.

## RLS expectations

- Enable RLS on every table. Never rely on frontend role claims; backend resolves the current profile role from trusted database state.
- Students select their own certificates and create only rows where `owner_id = auth.uid()`; they cannot change issuer, hashes, signatures, or revocation state.
- Issuers can access their own organization/key records and certificates they issued; key writes require approved issuer status.
- Recruiters can read only certificate and report data with an active `certificate_shares` row for `auth.uid()`.
- SUPER_ADMIN access must be provisioned through trusted admin controls and audited.
- Audit rows are insert-only for the API role; no update/delete policies for ordinary users.
- Clients must have no insert/update/delete access to `blockchain_records`. Backend appends must use the restricted atomic RPC only; direct service-role table writes should also be avoided by application convention.
- Storage bucket policies must mirror certificate ownership and active sharing. Keep bucket private and signed URLs short-lived if used.

## Storage and backend integration

Create a private bucket named by `SUPABASE_STORAGE_BUCKET` (default `certificates-private`). Store PDFs under opaque server-generated UUID `.pdf` keys. Persist only that key and hash in PostgreSQL. Never return bucket URLs. The backend uses server-side service credentials for controlled operations and verifies each actor's permissions in application logic; RLS remains a second enforcement layer.

## Issuer organization authorization contract

The available schema notes did not define membership columns, approval fields, or enum values. The organization adapter therefore requires explicit confirmation before issuer operations are enabled in production (`ISSUER_ORG_SCHEMA_CONFIRMED=true`). It expects `organization_members(profile_id, organization_id, status, role)` and `organizations(id, status, approval_status)` by default, with column names and active/approved status values configurable through `ORG_*` environment variables. Missing fields, query failures, unknown statuses, or unconfirmed mapping fail closed. Shravya must confirm actual names and values before enabling the flag.

Proposed membership permissions: `OWNER` and `ADMIN` may register, rotate, and revoke keys; sign, revoke, and reissue certificates. `ISSUER` may read and sign. Only active memberships in organizations that are both approved and active authorize these operations. If a profile has more than one active organization membership, it must send `X-Organization-Id` (or a matching `organizationId` body/query field); conflicting selections are rejected. The selected ID is only a selector and is always checked against membership. The authenticated profile ID remains the audit actor and `created_by` value.

### Atomic ledger append RPC

Before setting `LEDGER_MODE=supabase`, Shravya must provide `append_ledger_block(p_block jsonb)`, implemented as a PostgreSQL function. Within one transaction it must:

1. Take a transaction-scoped advisory lock for the CERTISHIELD ledger.
2. Lock/read the current highest `block_index` row.
3. For an empty table, accept only the fixed genesis block (`block_index=0`, transaction ID `GENESIS`, zero previous hash, null certificate/issuer, zero fingerprint, GENESIS event).
4. Otherwise require `block_index = current_index + 1` and `previous_hash = current_block_hash`; raise an error containing `ledger head changed` when the caller built against a stale head so the backend can safely retry.
5. Insert the passed block ID, transaction ID, certificate ID, fingerprint, issuer, event type, timestamp, previous hash, and calculated block hash in one insert. Unique constraints must reject duplicate block and transaction IDs.
6. Be `SECURITY DEFINER` only if required, set a fixed safe `search_path`, revoke execute from `PUBLIC`/client roles, and grant execute only to the backend service role.

#### Ledger `issuer_id` nullability by `event_type`
- `GENESIS`: `certificate_id` and `issuer_id` must both be `NULL`.
- `CERTIFICATE_REGISTERED` and `CERTIFICATE_VERIFIED`: `certificate_id` must be non-null; `issuer_id` may be `NULL` (when a student uploads an unsigned PDF via `POST /api/certificates/upload`, or when `POST /api/verification/:id` verifies an unsigned/untrusted certificate) or non-null if issuer-attributed.
- `SIGNATURE_VERIFIED`, `CERTIFICATE_REVOKED`, and `CERTIFICATE_REISSUED`: `certificate_id` and `issuer_id` must both be non-null (`issuer_id` references `organizations.id`).

The backend computes SHA-256 from deterministic canonical serialization, checks the entire chain before appending, and verifies the inserted row appears in the chain. The RPC is not deployed or live-tested by this backend task. Configure `LEDGER_MODE=supabase` only after the schema and RPC are applied and concurrency/integrity checks pass against the project Supabase instance.
