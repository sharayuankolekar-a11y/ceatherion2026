# CERTISHIELD backend security implementation status

This is an implementation and handoff report, not a production-readiness claim. Backend changes are limited to `server/` and backend documentation. No frontend files, shared migrations, commits, or pushes were made.

## Architecture and trust boundaries

- Express 5 validates JWTs with Supabase Auth and resolves roles from `profiles`; request-supplied role claims are not trusted.
- Certificate bytes are hashed with SHA-256, stored under opaque keys in a private Supabase bucket (or local development storage), and downloaded only after server-side ownership/share checks.
- Ed25519 signatures cover canonical certificate records. Public key proof-of-possession binds issuer and key ID. Local development private keys use AES-256-GCM; production needs an installed KMS/HSM `IssuerSigningProvider`.
- The ledger is a centralized, hash-linked audit structure. It is not decentralized blockchain consensus and cannot protect against a privileged operator rewriting both rows and trusted checkpoints.
- PDF analysis uses bounded metadata, structure, text, image/font signals, optional local OCR, and optional explicitly enabled AI analysis of extracted summaries. Risk is advisory and separate from integrity and signature checks.
- Audit records are persisted by the configured adapter, but production-grade immutability and retention depend on database permissions and independent retention controls.

## API additions

Sharing: `POST/GET /api/certificates/:id/shares`, `DELETE /api/certificates/:id/shares/:shareId`, and `GET /api/certificates/:id/shared-document`. Shares are recruiter-specific, expire within 90 days, and are checked on report, verification, and document access. Access is logged.

Lifecycle: `POST /api/issuers/:id/revoke-certificate` accepts an optional reason. `POST /api/issuers/:id/reissue` accepts a replacement PDF and links its metadata to the prior certificate. Historical signature rows are retained. See [API_CONTRACT.md](API_CONTRACT.md) for the complete route list.

## Supabase requirements and status

Supabase repository adapters already cover certificates, issuer keys, signatures, ledger, audit logs, and document fingerprints. Sharing now uses a repository abstraction with a memory adapter for tests/local runs and a Supabase adapter. Production share grants and key rotation require `grant_certificate_share` and `rotate_issuer_key`; an example proposal is in `supabase-integration/2026-12-backend-functions.sql`.

The Supabase storage adapter uses a private bucket and does not expose bucket URLs. Supabase Auth, schema compatibility, RLS, RPCs, private bucket policies, and actual credential-backed persistence have not been integration-tested. Do not set production deployment status based on mock/local tests. Schema changes are proposals only for Shravya; do not apply them without her review.

Issuer authorization now uses `organizations.id` for certificate/key issuer references and `organization_members` to resolve the authenticated profile. Membership status, organization active/approval values, and column names are configurable; the adapter fails closed until the schema mapping is confirmed. Multi-organization actors must explicitly select a membership. `OWNER`/`ADMIN` may manage keys and certificate lifecycle; `ISSUER` may read/sign. The exact expected contract is documented in `BACKEND_DATABASE_CONTRACT.md`.

Current repository gaps still requiring schema-owner implementation or follow-up include persistent verification history, organization approval/management, atomic certificate-revocation plus ledger recording, reissuance transaction handling, and durable out-of-process local adapters. Certificate/issuer/signature local adapters remain process-memory only. The local ledger lock coordinates only one process; local head checkpoint is not independently protected against rewriting both ledger files.

## Security review notes

- Helmet, CORS origin allow-list, bounded JSON and PDF sizes, rate limiting, UUID storage names, PDF validation, traversal checks, parameterized Supabase queries, and centralized error handling are present.
- Service-role secrets remain server-side. Never add them to frontend configuration.
- Share access verifies object identity, recruiter role at grant, expiry and revocation at read. The production RPC and RLS policy must match the proposed contract.
- Key rotation is atomic only when the required Supabase RPC is installed; production signing is disabled until the application bootstrap injects a KMS/HSM provider.
- Revocation and reissue currently perform multiple writes. A partial failure can leave status/history/ledger disagreement; reconcile using audit/ledger data until a transaction RPC is deployed.
- OCR/AI failures are represented in the analysis report. AI receives extracted summary text only and is invoked only on explicit caller opt-in.
- The current test run is isolated and does not claim Supabase live-integration coverage.

## Team handoff

**Shravya (database):** review the contract in [BACKEND_DATABASE_CONTRACT.md](BACKEND_DATABASE_CONTRACT.md); align exact table/column/FK names; add `expires_at` and `revoked_at` to shares; install and test atomic share grant, key rotation, and ledger append RPCs; design atomic revoke/reissue + ledger/history; add verification history; enforce RLS and private bucket policies; run concurrency and rollback tests in a dedicated Supabase project. The SQL under `supabase-integration/` is not a migration.

**Sharayu (frontend):** call student upload/list/report APIs using the Supabase access token; show separate hash, signature/issuer, ledger, revocation, and fraud states; create shares with a recruiter UUID and expiry; revoke by share ID; let recruiters verify/download only after server permission. Never use service-role credentials or rely on frontend roles for authorization.

## Local commands and deployment

From `server/`: `npm ci`, `Copy-Item .env.example .env`, configure a local encryption key if using keygen, `npm run dev`, `npm run build`, `npm test`, `npm run lint`, `npm start`. Local storage/ledger and in-memory repositories are development aids.

Production deployment must use Node 24, HTTPS termination, secret manager-provided Supabase URL/service role/issuer KMS configuration, approved production CORS origins, private bucket and RLS, applied database RPCs, `NODE_ENV=production`, `LEDGER_MODE=supabase`, and health monitoring. Run a dedicated credential-backed smoke and concurrency test before enabling write traffic. The server now handles SIGINT/SIGTERM with graceful HTTP close; actual deployment and external KMS configuration remain unverified.
