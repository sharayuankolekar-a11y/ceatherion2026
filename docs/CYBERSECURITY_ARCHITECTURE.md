# CERTISHIELD cybersecurity architecture

```mermaid
flowchart LR
  S[Student Dashboard] --> U[Authenticated Secure Upload]
  U --> V[PDF MIME, signature and size validation]
  V --> ST[Private Storage]
  V --> SC[PDF Security Scanner]
  SC --> H[SHA-256 Engine]
  H --> DB[(Certificate Hash Repository)]
  H --> SIG[Ed25519 Signature Verification]
  SIG --> TRUST[Issuer Key Trust and Revocation]
  H --> LED[Tamper-Evident Hash-Linked Ledger]
  LED --> LSTORE[(Local JSON + head checkpoint)]
  LED --> SSTORE[(Supabase atomic append RPC)]
  SC --> FR[Heuristic Fraud Risk]
  SC --> OCR[Optional Local Tesseract OCR]
  FR --> DEDUP[Normalized Text Fingerprint Index]
  FR --> AI{Configured and explicitly authorized?}
  AI -->|Yes, bounded summary only| EXT[Configured AI Provider]
  EXT --> FR
  AI -->|No| FR
  DB --> REPORT[Separate-Status Verification Report]
  TRUST --> REPORT
  LED --> REPORT
  FR --> REPORT
  REPORT --> R[Authorized Recruiter Dashboard]
  U --> AUDIT[Append-Only Audit Events]
  SIG --> AUDIT
  LED --> AUDIT
```

## Trust boundaries

Supabase JWTs establish identity; backend profile lookup establishes role. PDF data is untrusted and validated before storage. The Supabase bucket is private. Public-key signatures establish signed-record integrity only when the key is trusted and active. The hash-linked ledger detects modification relative to its persisted head; a local file ledger does not resist an attacker who can rewrite the entire file. Audit append-only behavior is application-level only; production requires database permissions, immutable/WORM backups, restricted service credentials, alerting, and independent retention controls. OCR is optional and not currently configured. Metadata heuristics cannot prove forgery.

Issuer identity is the organization UUID. Each operation resolves the authenticated profile through an active `organization_members` membership, checks the operation permission, and confirms the organization is approved and active. Multi-organization members must send a selected organization ID, which the service validates against membership. `OWNER`/`ADMIN` can manage keys and certificate lifecycle; `ISSUER` can read and sign. Profile UUID remains the audit actor and `created_by` value. Because the earlier schema proposal did not define membership columns or statuses, production issuer operations remain disabled until the mapping is confirmed and `ISSUER_ORG_SCHEMA_CONFIRMED=true` is configured.

Certificate sharing is enforced in backend middleware and repository lookups. A recruiter must have an active row with a future expiry and no revocation timestamp; grant creation checks the target profile role. Production needs the matching RLS policy and transaction-backed grant RPC. Downloads are streamed only after authorization and audited.

Issuer signing uses an `IssuerSigningProvider` boundary. The local provider decrypts development keys only for the operation and clears the returned key buffer. Production must inject a KMS/HSM implementation before enabling signing. No cloud KMS is configured or live-tested. Supabase key rotation uses a transaction RPC proposal; certificate revoke/reissue spans multiple writes today and needs a transaction RPC plus reconciliation monitoring.

## Ledger guarantees and limits

The local adapter serializes appends within one Node process, atomically replaces the ledger file, and stores the expected head in a separate checkpoint. This detects ordinary ledger truncation while the checkpoint survives. It cannot coordinate separate server processes, and someone who can rewrite both files can rebuild the chain. The Supabase adapter uses a required transaction-locked RPC for concurrent writes. A centralized database has no decentralized consensus, validator network, or absolute immutability. Production needs append-only controls and offsite/immutable head anchoring to detect privileged deletion or complete rewrites.

## Document-analysis limits

PDF processing is bounded by byte, page, image-pixel, text, and parser/OCR/AI time limits. Metadata, fonts, image dimensions, and text-position markers are heuristics; compressed or obfuscated streams and visual placement can hide details. Local Tesseract processes only the first page. OCR may be wrong and remains unverified; confidence is included only when supplied by the OCR engine. External AI receives no PDF binary and is never called without explicit request authorization, but an authorized extracted-text summary may contain personal data. Provider failure is reported without fabricated findings. No heuristic or AI score proves forgery, and cryptographic failures stay independent.
