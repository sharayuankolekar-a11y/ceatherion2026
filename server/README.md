# CERTISHIELD backend

Node.js 24, Express 5 and strict TypeScript backend for certificate integrity and trust checks. Local storage, ledger, and audit adapters are for development only; production requires Supabase credentials and approved database policies. No migrations are included because the database owner maintains schema.

## Setup

```powershell
cd server
npm install
Copy-Item .env.example .env
npm run dev
```

Set `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY` and private bucket name in `.env` before authenticated use. Keep `.env` out of Git. Never expose the service role key in frontend code. Set production `NODE_ENV=production`; production requires `LEDGER_MODE=supabase`. `CORS_ORIGIN` accepts comma-separated origins. `MAX_FILE_SIZE_MB` controls upload limits. Development defaults to `LEDGER_MODE=local`.

## Commands

```powershell
npm run dev
npm run build
npm start
npm test
npm run test:watch
npm run lint
```

## Security modules

- Upload: memory-buffered, one PDF, MIME and `%PDF-`/`%%EOF` checks, maximum size, generated UUID object keys, private bucket/local development path.
- Hashing: Node crypto SHA-256 over actual bytes and constant-time hash comparison.
- Signature: Ed25519 canonical JSON signing and verification. The local key generator encrypts private keys with AES-256-GCM under `ISSUER_KEY_ENCRYPTION_KEY`; registration requires a proof of possession over issuer and key IDs. API requests never accept or return private keys. Production signing needs a KMS/HSM-backed `PrivateKeyProvider` implementation.
- Ledger: canonical SHA-256 hash-linked blocks, unique block/transaction IDs, genesis validation, supported certificate events, whole-chain checks, local file persistence with a separate head checkpoint, and process-local append serialization. Supabase mode calls a transaction-locked append RPC; the adapter is implemented but not live-tested without Shravya's schema/RPC and credentials. This is a centralized tamper-evident ledger, not decentralized blockchain infrastructure.
- Analysis: bounded PDF metadata, structure, embedded image/font, text, OCR adapter, duplicate-text and heuristic risk analysis. Indicators do not prove forgery.
- Auth/RBAC: Supabase JWT verification and server-side profile role lookup. Issuer identity is `organizations.id`; active `organization_members` membership and organization approval/active status are checked for issuer actions. Recruiter reads require explicit, non-revoked, unexpired sharing.
- Audit: append-only application API; database permissions and immutable retention controls are needed for production-grade tamper resistance.

## API

See `../docs/API_CONTRACT.md` for request and response formats. Health is `GET /api/health`. Upload field is multipart `file`; storage keys and private URLs are never returned. Verification properties stay separate and do not claim a single universal VERIFIED state.

For a local issuer key, set `ISSUER_KEY_ENCRYPTION_KEY` to a securely generated base64 value containing 32 random bytes, then run `npm run keygen -- <organization-uuid> [keyId]`. The command writes an AES-256-GCM encrypted private key into ignored `.keys/` and prints the public key plus a registration proof bound to the organization ID. Submit those values with `X-Organization-Id` to `POST /api/issuers/register-key`; protect the encryption key separately from the encrypted key files. To sign, the certificate must already identify that `organizations.id`, and the certificate ID is passed to `POST /api/issuers/:id/sign`.

Issuer organization operations fail closed until the actual Supabase organization schema is confirmed. Review `../docs/BACKEND_DATABASE_CONTRACT.md`, set `ISSUER_ORG_SCHEMA_CONFIRMED=true` only after the table/column/status mapping is verified, and configure the `ORG_*` variables to the deployed names and values. `OWNER` and `ADMIN` memberships can manage keys and certificate lifecycle; `ISSUER` memberships can read and sign. Multi-organization users must select an organization for issuer operations.

Supabase key rotation calls `rotate_issuer_key`, which must be installed atomically from the proposal SQL. `IssuerSigningProvider` is the KMS/HSM boundary; `configureIssuerSigningProvider()` installs the production implementation during server bootstrap. The included local provider refuses to sign in production. No cloud KMS adapter is configured or claimed here.

## Sharing, revocation, and reissuance

Students can create bounded sharing grants with `POST /api/certificates/:id/shares`, list them with `GET /api/certificates/:id/shares`, and revoke with `DELETE /api/certificates/:id/shares/:shareId`. Expiry is required and capped at 90 days. Recruiter document access uses `/api/certificates/:id/shared-document`; report and verification endpoints also enforce active sharing. Configure the proposed expiry-aware `certificate_shares` schema and `grant_certificate_share` RPC before production. Short-lived signed URLs are intentionally not returned; downloads are streamed after each authorization check.

Issuers can revoke with a reason via `POST /api/issuers/:id/revoke-certificate` and reissue with multipart `file` via `POST /api/issuers/:id/reissue`. The replacement records `metadata.previousCertificateId`; old signature rows remain. The application records revocation and ledger events, but these separate service-role operations are not atomic. Install a database transaction/RPC and reconciliation job before relying on this lifecycle in production.

## Document fraud analysis, OCR, and optional AI

The fraud report includes PDF Info/XMP dates, author/creator/producer, page count and dimensions, embedded image dimensions, visible font names, extracted text, labeled credential fields (student name, institution, certificate ID, course, issue date, grade when found), OCR provenance/confidence, duplicate-text checks, evidence-bearing anomalies, score/category, and manual-review guidance. Parsing is bounded by byte, page, image-pixel, text, and timeout limits. A literal-string fallback handles simple uncompressed PDF text streams.

Set `OCR_PROVIDER=tesseract` and optionally `OCR_TESSERACT_PATH` to enable local OCR. Install Tesseract separately. It renders and analyzes the first page only; command execution uses `execFile` with a fixed argument array, timeout, bounded output, and temporary files that are removed. OCR is optional and recognized fields remain unverified.

AI is disabled unless `AI_ANALYSIS_URL` and `AI_ANALYSIS_API_KEY` are configured together. Use HTTPS, except local development endpoints. Even when configured, the provider is called only when a verification POST explicitly includes `allowExternalAi=true`. It receives a bounded text and metadata summary, never the PDF binary; that summary may include personal information. Provider output is schema-validated and failures are reported without replacing heuristic analysis. The report identifies the actual source and never claims AI ran if it did not.

Scoring weights: active PDF content 35; truncation 20; parser failure 18; duplicate normalized text 18; suspicious demo text 15; future/conflicting metadata dates 15; inconsistent certificate IDs 14; metadata date mismatch 7; Info/XMP mismatch 6; unusual text offsets 6; OCR/PDF issue-date mismatch 5; font variation or unusual image dimensions 5; missing certificate ID 4; no metadata 2. Score is capped at 100. AI-only suggestions add 2/5/8 for LOW/MEDIUM/HIGH and are capped at 15 points. Categories: LOW 0–19, MEDIUM 20–44, HIGH 45–74, CRITICAL 75–100. Manual review starts at 20 points or any HIGH indicator. Missing metadata and unusual fonts are weak indicators, not forgery findings. Cryptographic failures remain separate and force the verification report's review flag regardless of risk score.

Duplicate content indexing stores a SHA-256 fingerprint of normalized extracted text only, not text content. The development index is process-local; Supabase deployments need `document_content_fingerprints` from the database contract.

## Ledger modes and integration

`LEDGER_MODE=local` persists blocks in `LOCAL_LEDGER_FILE` and expected head details in the adjacent `.head.json` file. Appends are serialized across repository instances in one Node process, with atomic file replacement. Do not run multiple local-mode backend processes against the same file. `LEDGER_MODE=supabase` selects `SupabaseLedgerRepository`; it requires `blockchain_records` and the atomic `append_ledger_block(p_block jsonb)` database RPC. The RPC must serialize writers with a transaction-scoped advisory lock, validate genesis/current-head/index/previous-hash rules, enforce uniqueness, and append one row atomically. Grant execution only to the server role. The adapter has not been tested against live Supabase credentials. A centralized ledger cannot prevent a privileged database operator from rewriting all history; use append-only controls and independently retained head checkpoints for stronger guarantees.

## Database integration

See `../docs/BACKEND_DATABASE_CONTRACT.md`. Current Supabase adapters expect certificates, profiles, issuer_keys, signature_records, certificate_shares, blockchain_records, and audit_logs. Ensure RLS, key approval, private storage policies, indexes, and the required ledger append RPC before production. The service role key remains server-only.

## Known limitations

Local in-memory certificate, issuer-key, and signature repositories are process-local and not durable. Supabase ledger adapter code is implemented but has not been tested against live credentials or Shravya's deployed RPC. Organization approval, full production issuer issuance, certificate sharing mutation endpoints, and login event capture remain schema-dependent. Ledger append and certificate revocation are separate operations and can require reconciliation if one persistence step fails. Local ledger checkpoints detect truncation only while the separate checkpoint survives; an attacker able to rewrite both files can rebuild a chain. The backend should be deployed behind HTTPS termination.
