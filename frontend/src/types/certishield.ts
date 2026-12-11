export type SecurityStatus =
  | 'INTEGRITY_VERIFIED'
  | 'ISSUER_VERIFIED'
  | 'SIGNATURE_VERIFIED'
  | 'UNSIGNED_STUDENT_SUBMISSION'
  | 'SUSPICIOUS_DOCUMENT'
  | 'VERIFICATION_PENDING'
  | 'REVOKED_CREDENTIAL';

export type DocumentType =
  | 'Degree'
  | 'Marksheet'
  | 'Coursera'
  | 'Google Cloud'
  | 'Internship'
  | 'Hackathon'
  | 'Professional';

export type SignatureStatus = 'VALID' | 'INVALID' | 'UNSIGNED';

export type LedgerMode = 'LOCAL_SIMULATED' | 'ETHEREUM_TESTNET';

export type RevocationStatus = 'ACTIVE' | 'REVOKED';

export interface PdfMetadata {
  producer: string;
  creator: string;
  createdDate: string;
  modifiedDate: string;
  fontCount: number;
}

export interface CertificateRecord {
  id: string;
  title: string;
  documentType: DocumentType;
  issuerName: string;
  isTrustedIssuer: boolean;
  uploadedAt: string;
  fileName: string;
  sha256Hash: string;
  signatureStatus: SignatureStatus;
  signatureAlgorithm: string;
  blockchainTxHash: string;
  blockIndex: number;
  previousBlockHash: string;
  ledgerMode: LedgerMode;
  revocationStatus: RevocationStatus;
  fraudRiskScore: number;
  anomalies: string[];
  pdfMetadata: PdfMetadata;
  // Optional fields for enhanced verification & selective disclosure UX
  studentName?: string;
  studentUsn?: string;
  cgpaOrGrade?: string;
  credentialCode?: string;
  signatureFingerprint?: string;
  thresholdSummary?: string;
  shareToken?: string;
  revocationReason?: string;
  revokedAt?: string;
}

export type IssuerApprovalStatus =
  | 'APPROVED_TRUSTED_ISSUER'
  | 'PENDING_SUPER_ADMIN_APPROVAL';

export type KeyAlgorithm = 'Ed25519' | 'RSA-2048';

export interface IssuerOrganizationProfile {
  organizationId: string;
  name: string;
  domain: string;
  registrationNumber: string;
  approvalStatus: IssuerApprovalStatus;
  keyAlgorithm: KeyAlgorithm;
  publicKeyPem: string;
  keyFingerprint: string;
  keyRegisteredAt: string;
}

export interface IssueOfficialCertificatePayload {
  studentName: string;
  studentUsn: string;
  title: string;
  documentType: DocumentType;
  cgpaOrGrade: string;
  issuerName?: string;
  file: File;
}

export interface IssuerAuditEvent {
  id: string;
  actor: string;
  action: string;
  targetCertificate: string;
  timestamp: string;
  outcome: 'SUCCESS' | 'WARNING' | 'ALERT' | 'INFO';
}

export interface AuditTrailEntry {
  id: string;
  actor: string;
  action: string;
  timestamp: string;
  outcome: 'SUCCESS' | 'WARNING' | 'ALERT' | 'INFO';
  details?: string;
}

export interface FieldPrivacySettings {
  showFullName: boolean;
  showIssuingOrganization: boolean;
  showDegreeTitle: boolean;
  showExactCgpa: boolean;
  showHomeAddress: boolean;
  showPhoneNumber: boolean;
}

export interface RecruiterInboxSubmission {
  id: string;
  certificateId: string;
  shareToken: string;
  qrPayload: string;
  qrDataUrl: string;
  sentAt: string;
  expiresAt: string;
  privacy: FieldPrivacySettings;
  certificateTitle: string;
  issuerName: string;
  candidateName: string;
  fileName: string;
  filePreviewDataUrl?: string;
  fileMimeType?: string;
}

export interface SecurityVerificationReport {
  certificateId: string;
  title: string;
  documentType: DocumentType;
  fileName: string;
  uploadedAt: string;
  studentLabel: string;
  selectiveDisclosureApplied: boolean;
  thresholdStatement?: string;
  privacy?: FieldPrivacySettings;
  disclosedProfile?: {
    fullName: string;
    issuingOrganization: string;
    degreeTitle: string;
    cgpaOrScore: string;
    homeAddress: string;
    phoneNumber: string;
  };
  filePreviewDataUrl?: string;
  fileMimeType?: string;
  // 1. Document Integrity Status
  documentIntegrityStatus: {
    status: SecurityStatus;
    verified: boolean;
    summary: string;
  };
  // 2. SHA-256 Hash Fingerprint (Registered vs Recalculated)
  sha256Hash: {
    registeredHash: string;
    recalculatedHash: string;
  };
  // 3. Hash Comparison Result
  hashComparisonResult: 'MATCH' | 'MISMATCH';
  // 4. Digital Signature Status
  digitalSignatureStatus: {
    status: SignatureStatus;
    badge: SecurityStatus;
    algorithm: string;
    signatureFingerprint: string;
    summary: string;
  };
  // 5. Issuer Trust Status
  issuerTrustStatus: {
    issuerName: string;
    isTrustedIssuer: boolean;
    badge: SecurityStatus;
    registryNote: string;
  };
  // 6. Blockchain Ledger Record
  blockchainRecordStatus: {
    blockIndex: number;
    currentBlockHash: string;
    previousBlockHash: string;
    ledgerMode: LedgerMode;
    anchoredAt: string;
    chainIntegrity: 'ANCHORED' | 'NOT_ANCHORED' | 'REVOCATION_RECORDED';
  };
  // 7. PDF Metadata Analysis
  pdfMetadataAnalysis: {
    producer: string;
    creator: string;
    createdDate: string;
    modifiedDate: string;
    fontCount: number;
    timestampConsistent: boolean;
    analysisNote: string;
  };
  // 8. Document Anomaly Indicators
  documentAnomalyIndicators: {
    count: number;
    severity: 'NONE' | 'LOW' | 'MEDIUM' | 'HIGH';
    indicators: string[];
  };
  // 9. AI-Assisted Fraud-Risk Assessment
  aiFraudRiskAssessment: {
    riskScore: number;
    riskTier: 'LOW' | 'MODERATE' | 'ELEVATED' | 'CRITICAL';
    badge: SecurityStatus;
    disclaimer: string;
    signals: string[];
  };
  // 10. Revocation Status
  revocationStatus: {
    status: RevocationStatus;
    badge?: SecurityStatus;
    checkedAt: string;
    reason?: string;
  };
  // 11. Security Audit Log Trail
  auditTrail: AuditTrailEntry[];
}

export interface SharePermissionConfig {
  certificateId: string;
  shareToken: string;
  qrPayload: string;
  discloseFullDetails: boolean;
  selectiveDisclosureThresholdOnly: boolean;
  expiresAt: string;
  hidePersonalAddress?: boolean;
  hidePhoneNumber?: boolean;
  privacy?: FieldPrivacySettings;
  recruiterId?: string;
  shareId?: string;
}

export interface UploadCertificatePayload {
  file: File;
  title?: string;
  documentType: DocumentType;
  issuerName?: string;
}

// Express backend contract types (docs/API_CONTRACT.md)
export interface BackendHealthResponse {
  status: string;
  storage: string;
  ledger: string;
  timestamp: string;
}

export interface BackendCertificate {
  id: string;
  ownerId: string;
  issuerId?: string;
  sha256: string;
  signature?: string;
  status: 'ACTIVE' | 'REVOKED';
  createdAt: string;
  metadata?: Record<string, unknown>;
}

export interface BackendLedgerBlock {
  index: number;
  blockId: string;
  transactionId: string;
  certificateId: string;
  certificateRef?: string;
  fingerprint: string;
  issuerRef?: string;
  eventType: string;
  timestamp: string;
  previousHash: string;
  hash: string;
}

export interface BackendFraudAnomaly {
  code: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH';
  evidence: string;
  explanation: string;
  source: 'HEURISTIC' | 'AI';
  weight?: number;
}

export interface BackendVerificationResponse {
  certificateId: string;
  fingerprint: {
    registered: string;
    submitted: string;
    status: 'INTEGRITY_VERIFIED' | 'INTEGRITY_FAILED';
  };
  signature:
    | 'SIGNATURE_VALID'
    | 'SIGNATURE_INVALID'
    | 'UNSIGNED'
    | 'UNKNOWN_ISSUER'
    | 'KEY_REVOKED';
  issuer: 'ISSUER_TRUSTED' | 'ISSUER_UNVERIFIED';
  ledger:
    | 'LEDGER_VALID'
    | 'LEDGER_INVALID'
    | {
        valid: boolean;
        errors?: string[];
        checkedBlocks?: number;
        firstInvalidIndex?: number;
      };
  revocation: 'REVOKED' | 'NOT_REVOKED' | 'ACTIVE';
  reviewRequired: boolean;
  status?: string;
  fraud?: {
    analysisStatus?: string;
    analysisSources?: Record<string, unknown>;
    metadata?: Record<string, unknown>;
    structure?: {
      fontNames?: string[];
      pageCount?: number;
    };
    extractedText?: string;
    credentialFields?: Record<string, { value: string; source: string } | null>;
    anomalies?: BackendFraudAnomaly[];
    score?: number;
    classification?: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
    manualReviewRecommended?: boolean;
    explanation?: string;
  };
  audit?: string;
}

export interface BackendAuditEvent {
  eventId: string;
  actorId?: string;
  action: string;
  targetId?: string;
  timestamp: string;
  outcome: 'SUCCESS' | 'FAILURE';
  metadata?: Record<string, unknown>;
}
