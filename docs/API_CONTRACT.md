# CERTISHIELD API contract

Base path: `/api`. Except for health, endpoints require `Authorization: Bearer <Supabase access token>`. JSON errors are `{ "error": "..." }`. Multipart uploads use form field `file`. PDF upload cap comes from `MAX_FILE_SIZE_MB`.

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
| `POST /issuers/register-key` | ISSUER, SUPER_ADMIN | `{keyId,publicKey,proof}` (PEM public key and base64 possession proof) | `201 {keyId,status,createdAt}`; proof binds issuer ID and key ID; private key is never sent |
| `POST /issuers/rotate-key` | ISSUER, SUPER_ADMIN | `{keyId,publicKey,proof}` | `201 {keyId,status,createdAt}`; previous active issuer keys are revoked before new key activation |
| `POST /issuers/keys/:keyId/revoke` | Owning ISSUER or SUPER_ADMIN | — | `{keyId,status:REVOKED}` |
| `POST /issuers/:certificateId/sign` | Issuing ISSUER, SUPER_ADMIN | — | `201 {certificateId,keyId,signature,algorithm}`; issuer private key is retrieved from configured key provider, never supplied by client |
| `POST /issuers/verify-signature` | Authenticated | `{certificateId,keyId?}` | `{status,keyId}`: SIGNATURE_VALID, SIGNATURE_INVALID, UNSIGNED, UNKNOWN_ISSUER, or KEY_REVOKED; compares current canonical certificate fields with the signed payload |
| `POST /issuers/:id/revoke-certificate` | Issuing ISSUER or SUPER_ADMIN | Optional `{reason}` | `{certificateId,status}` |
| `POST /issuers/:id/reissue` | Issuing ISSUER or SUPER_ADMIN | `multipart file` | `201 {id,previousCertificateId,sha256,status,createdAt}`; existing signatures remain historical |
| `GET /blockchain/chain` | ISSUER, RECRUITER, SUPER_ADMIN | — | `{mode,persistence,blocks}`; states local file or configured Supabase adapter |
| `GET /blockchain/verify` | ISSUER, RECRUITER, SUPER_ADMIN | — | `{valid,errors,checkedBlocks,firstInvalidIndex?}`; validates the full chain and local head checkpoint |
| `GET /blockchain/certificate/:id/history` | ISSUER, shared RECRUITER, SUPER_ADMIN | — | Array of matching blocks in ledger order |
| `GET /audit/logs?limit=100` | SUPER_ADMIN | — | Newest-first audit event array |

Verification results never collapse to an overall VERIFIED value. `INTEGRITY_VERIFIED` means byte equality with the registered hash only. Signature and issuer trust require a registered active issuer key. Metadata anomalies are heuristics, not proof of fraud. Upload role is STUDENT; issuer signing/issuance workflow awaits approved organization schema and key management policy.

## Ed25519 signature flow

1. Generate a local demo key with `npm run keygen -- <issuer-profile-uuid> [keyId]`. It writes only AES-256-GCM ciphertext to the ignored `.keys/` directory and prints the public key and one-time proof. Set `ISSUER_KEY_ENCRYPTION_KEY` first.
2. Register with `{ "keyId": "issuer-2026-a", "publicKey": "-----BEGIN PUBLIC KEY-----...", "proof": "base64-signature" }`. The proof signs `CERTISHIELD-ISSUER-KEY-REGISTRATION\n<keyId>\n<authenticated issuer ID>`. The API verifies proof and matching locally protected private key before registration.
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
