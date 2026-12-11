# CERTISHIELD API contract

Base path: `/api`. Except for health, endpoints require `Authorization: Bearer <Supabase access token>`. JSON errors are `{ "error": "..." }`. Multipart uploads use form field `file`. PDF upload cap comes from `MAX_FILE_SIZE_MB`.

Issuer identity is `organizations.id`. Issuer routes require an active `organization_members` row for the authenticated `profiles.id`, an approved and active organization, and an operation-appropriate membership role. Supply `X-Organization-Id` when selecting an organization (or `organizationId` in JSON/query); it is validated against membership. Selection is mandatory when a profile has multiple active organization memberships. The user profile ID remains the audit actor.

| Method and path | Roles | Request | Response |
|---|---|---|---|
| `GET /health` | Public | — | `{status,storage,ledger,timestamp}` |
| `POST /certificates/upload` | STUDENT | `multipart/form-data file` | `201 {id,sha256,status,createdAt}`; duplicate fingerprint returns 409 |
| `GET /certificates` | Authenticated | — | Array of own certificates (admin sees all); no storage keys |
| `GET /certificates/:id` | Owner, issuer of record, admin | — | Certificate metadata without storage key |
| `GET /certificates/:id/document` | Owner, issuer of record, admin | — | PDF attachment; audits download |
| `POST /certificates/:id/shares` | Owning STUDENT | `{recruiterId,expiresAt}` (ISO timestamp, max 90 days) | `201 {id,certificateId,recruiterId,expiresAt}`; recipient must be a recruiter profile |
| `GET /certificates/:id/shares` | Owning STUDENT | — | Share records for the certificate |
| `DELETE /certificates/:id/shares/:shareId` | Owning STUDENT | — | `204`; revoked access is denied immediately |
| `GET /certificates/:id/shared-document` | Owner, issuer of record, admin, active shared recruiter | — | PDF streamed after object-level authorization and audited |
| `DELETE /certificates/:id` | Owner, issuer of record, admin | — | `204`; deletion is destructive and should be disabled if retention policy requires it |
| `POST /verification/hash` | Authenticated | `multipart file` | `{sha256}`; only computes a fingerprint |
| `POST /verification/:id` | Owner, issuing issuer, admin, or explicitly shared recruiter | Optional `multipart file`; omitted means stored PDF | Report with separate integrity, signature, issuer, ledger, revocation, and risk fields |
| `GET /verification/:id/report` | Same as above | — | Current reference and ledger report; does not assert an uploaded-document match |
| `POST /issuers/register-key` | Approved organization OWNER/ADMIN membership | `{keyId,publicKey,proof,organizationId?}` | `201 {keyId,status,createdAt}`; proof binds `organizations.id` and key ID; private key is never sent |
| `POST /issuers/rotate-key` | Approved organization OWNER/ADMIN membership | `{keyId,publicKey,proof,organizationId?}` | `201 {keyId,status,createdAt}`; organization-scoped atomic RPC is required in Supabase |
| `POST /issuers/keys/:keyId/revoke` | Owning organization OWNER/ADMIN membership | optional `organizationId` selector | `{keyId,status:REVOKED}` |
| `POST /issuers/:certificateId/sign` | Certificate organization OWNER/ADMIN/ISSUER membership | optional `organizationId` selector | `201 {certificateId,keyId,signature,algorithm}`; selected organization must own certificate and key |
| `POST /issuers/verify-signature` | Certificate owner, its issuer organization member, active shared recruiter, SUPER_ADMIN | `{certificateId,keyId?}` | `{status,keyId}`: SIGNATURE_VALID, SIGNATURE_INVALID, UNSIGNED, UNKNOWN_ISSUER, or KEY_REVOKED; compares current canonical certificate fields with the signed payload |
| `POST /issuers/:id/revoke-certificate` | Certificate organization OWNER/ADMIN membership | Optional `{reason,organizationId?}` | `{certificateId,status}`; `created_by` and audit actor use authenticated profile ID |
| `POST /issuers/:id/reissue` | Certificate organization OWNER/ADMIN membership | `multipart file`, optional `organizationId` field or header | `201 {id,previousCertificateId,sha256,status,createdAt}`; issuer ID remains organization ID and creator is actor profile |
| `GET /blockchain/chain` | ISSUER member of selected organization, SUPER_ADMIN | `X-Organization-Id` when multi-organization | `{mode,persistence,blocks}`; issuer responses include only blocks for the selected organization |
| `GET /blockchain/verify` | ISSUER organization member, SUPER_ADMIN | `X-Organization-Id` when multi-organization | `{valid,errors,checkedBlocks,firstInvalidIndex?}`; validates the full chain and local head checkpoint |
| `GET /blockchain/certificate/:id/history` | Owning issuer organization member, shared RECRUITER, SUPER_ADMIN | `X-Organization-Id` when multi-organization | Array of matching blocks in ledger order |
| `GET /audit/logs?limit=100` | SUPER_ADMIN | — | Newest-first audit event array |

Verification results never collapse to an overall VERIFIED value. `INTEGRITY_VERIFIED` means byte equality with the registered hash only. Signature and issuer trust require a registered active issuer key. Metadata anomalies are heuristics, not proof of fraud. Upload role is STUDENT. Issuer authorization fails closed until `ISSUER_ORG_SCHEMA_CONFIRMED=true` and the schema mapping is confirmed by the database owner.

## Ed25519 signature flow

1. Generate a local demo key with `npm run keygen -- <organization-uuid> [keyId]`. It writes only AES-256-GCM ciphertext to the ignored `.keys/` directory and prints the public key and one-time proof. Set `ISSUER_KEY_ENCRYPTION_KEY` first.
2. Register with `{ "keyId": "issuer-2026-a", "publicKey": "-----BEGIN PUBLIC KEY-----...", "proof": "base64-signature", "organizationId": "<org UUID>" }` or the `X-Organization-Id` header. The proof signs `CERTISHIELD-ISSUER-KEY-REGISTRATION\n<keyId>\n<authenticated organization ID>`. The API verifies proof and matching locally protected private key before registration.
3. Sign an issued certificate with `POST /api/issuers/<certificateId>/sign`. The canonical record includes `id`, `sha256`, `issuerId`, `ownerId`, `createdAt`, and `metadata`; object keys are sorted recursively before signing.
4. Verify with `{ "certificateId": "<id>" }` or include `keyId` to select a historical signature. Current record fields must equal the stored signed payload. A changed record fails verification; unknown or revoked keys have distinct states.

Rotation uses a new key ID and proof. Supabase rotation calls the atomic `rotate_issuer_key` RPC. Local rotation is an in-memory development adapter. Production signing requires installing a KMS/HSM `IssuerSigningProvider` via `configureIssuerSigningProvider()` during bootstrap; the default local provider refuses production signing.

Sharing is time-bounded to 90 days maximum. Production expects the expiry-aware `certificate_shares` columns and atomic `grant_certificate_share` RPC in `docs/supabase-integration/`. Direct PDF downloads stream from the private storage adapter only after authorization; the API does not return public or signed storage URLs.

Certificate revocation and reissuance write certificate status, revocation history, ledger events, and audit events as separate calls in the present route implementation. A failure between writes can leave reconciliation work. Use a schema-matched transaction/RPC before production issuance; the SQL proposal is not applied.

## Tamper-evident ledger

Each entry contains an index, block UUID, transaction UUID, certificate UUID reference, SHA-256 fingerprint, trusted issuer reference when available, event type, ISO timestamp, previous hash, and current block hash. Supported events are `CERTIFICATE_REGISTERED`, `CERTIFICATE_VERIFIED`, `SIGNATURE_VERIFIED`, `CERTIFICATE_REVOKED`, and `CERTIFICATE_REISSUED`. The genesis entry is generated automatically. Verification checks block contents, unique IDs, indices, hashes, links, genesis, and (in local mode) a separately persisted head checkpoint. Ledger validity is independent of document integrity and issuer authenticity.

Local mode writes `LOCAL_LEDGER_FILE` plus an adjacent `.head.json` checkpoint and serializes appends within one Node.js process. It does not coordinate multiple processes. Supabase mode requires `blockchain_records` and an atomic `append_ledger_block(p_block jsonb)` RPC. That RPC must acquire a transaction-scoped advisory lock, check current head/index and genesis invariants, enforce unique block and transaction IDs, and insert one block atomically. Grant execution only to the backend service role and deny direct client updates/deletes. Supabase mode is not live-validated until the schema/RPC are supplied and tested with credentials.

## Fraud analysis fields and provider controls

Verification report `fraud` contains `analysisStatus`, `analysisSources`, `metadata`, `structure`, a bounded `extractedText` excerpt, `credentialFields`, evidence-bearing `anomalies` (code/severity/evidence/explanation/source), score 0–100, classification, and manual-review guidance. OCR provenance distinguishes `AVAILABLE`, `NOT_CONFIGURED`, and `FAILED`, with confidence when supplied. AI provenance distinguishes `AVAILABLE`, `NOT_CONFIGURED`, `SKIPPED_REQUIRES_AUTHORIZATION`, and `FAILED`.

An external AI provider is called only when configured and the authenticated caller explicitly opts in on `POST /api/verification/:id` with `allowExternalAi=true` (multipart field or JSON boolean). The PDF bytes are not sent, but extracted text and metadata may contain personal information. `GET /report` does not call external AI. `reviewRequired` remains separate from risk and is raised for integrity, signature, ledger, revocation, or manual-risk conditions.
