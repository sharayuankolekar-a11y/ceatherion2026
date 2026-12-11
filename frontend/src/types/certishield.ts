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

export interface SecurityVerificationReport {
  certificateId: string;
  title: string;
  documentType: DocumentType;
  fileName: string;
  uploadedAt: string;
  studentLabel: string;
  selectiveDisclosureApplied: boolean;
  thresholdStatement?: string;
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
}

export interface UploadCertificatePayload {
  file: File;
  title?: string;
  documentType: DocumentType;
  issuerName?: string;
}

export type FinalVerificationStatus = 'VERIFIED' | 'SUSPICIOUS' | 'INCONCLUSIVE';

export interface ExtractedFieldValue {
  raw: string;
  normalized: string;
  source: 'PDF_TEXT' | 'OCR' | 'QR_CODE' | 'PDF_ANNOTATION';
  confidence?: number;
}

export interface FieldComparisonResult {
  field: 'holderName' | 'courseName' | 'certificateId' | 'issuer' | 'credentialStatus';
  label: string;
  officialValue: string | null;
  uploadedValue: string | null;
  normalizedOfficial: string | null;
  normalizedUploaded: string | null;
  status: 'MATCH' | 'MISMATCH' | 'UNAVAILABLE';
  explanation: string;
}

export interface ExplainableFinding {
  checkName: string;
  status: 'PASS' | 'FAIL' | 'WARN' | 'INCONCLUSIVE' | 'UNAVAILABLE';
  severity: 'LOW' | 'MEDIUM' | 'HIGH';
  evidence: string;
  explanation: string;
  performed: boolean;
}

export interface BackendVerificationReport {
  certificateId: string;
  finalStatus: FinalVerificationStatus;
  finalExplanation: string;
  verifiedAt: string;
  verificationSource: string;
  sha256: {
    uploadedFileHash: string;
    registeredHash: string | null;
    trustedOriginalHash: string | null;
    fileSizeBytes: number;
    integrityMatch: boolean;
    trustedOriginalMatch: boolean | null;
    explanation: string;
  };
  digitalSignature: {
    status: string;
    issuerTrust: 'ISSUER_TRUSTED' | 'ISSUER_UNVERIFIED';
    algorithm: string | null;
    keyId: string | null;
    explanation: string;
  };
  extractedDetails: {
    holderName: ExtractedFieldValue | null;
    courseName: ExtractedFieldValue | null;
    certificateId: ExtractedFieldValue | null;
    issuerName: ExtractedFieldValue | null;
    issueDate: ExtractedFieldValue | null;
    verificationUrls: string[];
    qrDecodedUrls: string[];
    rawTextPreview: string;
    textSource: string;
  };
  officialVerification: {
    adapterId: string;
    issuerDisplayName: string;
    verificationUrl: string | null;
    finalUrl: string | null;
    httpStatus: number | null;
    retrievalStatus: string;
    officialRecord: {
      holderName: string | null;
      courseName: string | null;
      certificateId: string | null;
      issuer: string | null;
      credentialStatus: 'ACTIVE' | 'REVOKED' | 'UNKNOWN';
    } | null;
    explanation: string;
    securityWarnings: string[];
    retrievedAt: string;
  };
  comparison: {
    overallStatus: 'MATCH' | 'MISMATCH' | 'INCONCLUSIVE';
    fields: FieldComparisonResult[];
    mismatchedFields: string[];
    summary: string;
  };
  forensics: {
    analysisStatus: string;
    riskScore: number;
    riskClassification: string;
    manualReviewRecommended: boolean;
    metadata: Record<string, unknown>;
    anomalies: Array<{ code: string; severity: string; evidence: string; explanation: string }>;
    explanation: string;
  };
  pixelComparison: {
    status: 'COMPLETED' | 'UNAVAILABLE';
    ssim: number | null;
    pixelDifferenceRatio: number | null;
    dimensions: { width: number; height: number } | null;
    changedRegions: Array<{ gridX: number; gridY: number; meanDifference: number }>;
    explanation: string;
  };
  findings: ExplainableFinding[];
}

export interface FieldPrivacySettings {
  showFullName: boolean;
  showIssuingOrganization: boolean;
  showDegreeTitle: boolean;
  showExactCgpa: boolean;
  showHomeAddress: boolean;
  showPhoneNumber: boolean;
}

export interface BackendCertificateItem {
  id: string;
  ownerId: string;
  issuerId?: string;
  sha256: string;
  status: 'ACTIVE' | 'REVOKED';
  createdAt: string;
  metadata?: {
    fileName?: string;
    fileSizeBytes?: number;
    documentType?: string;
    title?: string;
    [key: string]: unknown;
  };
  latestVerification?: BackendVerificationReport | null;
  shareInfo?: {
    shareId: string;
    createdAt: string;
    expiresAt: string;
    privacySettings?: FieldPrivacySettings;
  };
}

export interface ShareGrantRecord {
  id: string;
  certificateId: string;
  ownerId: string;
  recruiterId: string;
  createdAt: string;
  expiresAt: string;
  revokedAt?: string;
  privacySettings?: FieldPrivacySettings;
}
