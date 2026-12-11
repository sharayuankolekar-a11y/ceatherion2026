import type {
  AuditTrailEntry,
  BackendCertificateItem,
  BackendVerificationReport,
  CertificateRecord,
  DocumentType,
  FieldPrivacySettings,
  IssueOfficialCertificatePayload,
  IssuerApprovalStatus,
  IssuerAuditEvent,
  IssuerOrganizationProfile,
  KeyAlgorithm,
  SecurityStatus,
  SecurityVerificationReport,
  ShareGrantRecord,
  SharePermissionConfig,
  UploadCertificatePayload,
} from '../types/certishield';
import { getAccessToken } from './supabase';

export function getPrimarySecurityStatus(params: {
  revocationStatus: 'ACTIVE' | 'REVOKED';
  fraudRiskScore: number;
  isTrustedIssuer: boolean;
  signatureStatus: 'VALID' | 'INVALID' | 'UNSIGNED';
}): SecurityStatus {
  if (params.revocationStatus === 'REVOKED') {
    return 'REVOKED_CREDENTIAL';
  }
  if (params.signatureStatus === 'INVALID' || params.fraudRiskScore >= 50) {
    return 'SUSPICIOUS_DOCUMENT';
  }
  if (params.isTrustedIssuer && params.signatureStatus === 'VALID') {
    return 'ISSUER_VERIFIED';
  }
  if (params.signatureStatus === 'UNSIGNED') {
    return 'UNSIGNED_STUDENT_SUBMISSION';
  }
  return 'INTEGRITY_VERIFIED';
}

const API_BASE_URL = import.meta.env.VITE_API_URL || '/api';

const SANDBOX_STORAGE_KEY = 'certishield_sandbox_certificates_v1';
const SANDBOX_SHARES_KEY = 'certishield_sandbox_shares_v1';
const SANDBOX_ISSUER_KEY = 'certishield_sandbox_issuer_v1';
const SANDBOX_ISSUER_AUDIT_KEY = 'certishield_sandbox_issuer_audit_v1';

let liveBackendDetected = false;
const backendModeListeners = new Set<(isLive: boolean) => void>();

function setBackendMode(isLive: boolean): void {
  if (liveBackendDetected !== isLive) {
    liveBackendDetected = isLive;
    backendModeListeners.forEach((listener) => listener(isLive));
  }
}

export function isLiveBackend(): boolean {
  return liveBackendDetected;
}

export function subscribeBackendMode(
  listener: (isLive: boolean) => void
): () => void {
  backendModeListeners.add(listener);
  return () => {
    backendModeListeners.delete(listener);
  };
}

export async function probeBackendHealth(): Promise<boolean> {
  try {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 2500);
    const res = await fetch(`${API_BASE_URL}/health`, {
      method: 'GET',
      signal: controller.signal,
    });
    window.clearTimeout(timer);
    const ok = res.ok;
    setBackendMode(ok);
    return ok;
  } catch {
    setBackendMode(false);
    return false;
  }
}

async function authHeaders(extra: Record<string, string> = {}): Promise<Record<string, string>> {
  const token = await getAccessToken();
  return {
    ...extra,
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  };
}

async function parseError(res: Response, fallback: string): Promise<string> {
  try {
    const body = (await res.json()) as { error?: string };
    return body.error || `${fallback} (HTTP ${res.status})`;
  } catch {
    return `${fallback} (HTTP ${res.status})`;
  }
}

export async function fetchMyCertificates(): Promise<BackendCertificateItem[]> {
  const res = await fetch(`${API_BASE_URL}/certificates`, {
    method: 'GET',
    headers: await authHeaders(),
  });
  if (!res.ok) throw new Error(await parseError(res, 'Failed to load certificates'));
  return (await res.json()) as BackendCertificateItem[];
}

export async function uploadPdfToBackend(
  file: File,
  title?: string,
  documentType: DocumentType = 'Coursera'
): Promise<{
  id: string;
  sha256: string;
  status: 'ACTIVE' | 'REVOKED';
  createdAt: string;
  metadata?: Record<string, unknown>;
  verificationReport: BackendVerificationReport;
}> {
  const formData = new FormData();
  formData.append('file', file);
  if (title) formData.append('title', title);
  formData.append('documentType', documentType);
  const res = await fetch(`${API_BASE_URL}/certificates/upload`, {
    method: 'POST',
    headers: await authHeaders(),
    body: formData,
  });
  if (!res.ok) throw new Error(await parseError(res, 'Certificate upload failed'));
  return await res.json();
}

export async function verifyCertificateOnBackend(
  certificateId: string,
  file?: File
): Promise<BackendVerificationReport> {
  const headers = await authHeaders();
  let body: BodyInit | undefined;
  if (file) {
    const form = new FormData();
    form.append('file', file);
    body = form;
  }
  const res = await fetch(`${API_BASE_URL}/verification/${encodeURIComponent(certificateId)}`, {
    method: 'POST',
    headers,
    ...(body ? { body } : {}),
  });
  if (!res.ok) throw new Error(await parseError(res, 'Verification failed'));
  const data = (await res.json()) as { report: BackendVerificationReport };
  return data.report;
}

export async function fetchCertificateReportFromBackend(
  certificateId: string
): Promise<BackendVerificationReport> {
  const res = await fetch(`${API_BASE_URL}/verification/${encodeURIComponent(certificateId)}/report`, {
    method: 'GET',
    headers: await authHeaders(),
  });
  if (!res.ok) throw new Error(await parseError(res, 'Failed to load verification report'));
  const data = (await res.json()) as { report: BackendVerificationReport };
  return data.report;
}

export const DEFAULT_FIELD_PRIVACY: FieldPrivacySettings = {
  showFullName: true,
  showIssuingOrganization: true,
  showDegreeTitle: true,
  showExactCgpa: true,
  showHomeAddress: false,
  showPhoneNumber: false,
};

export async function shareCertificateOnBackend(
  certificateId: string,
  input: {
    recruiterEmail?: string;
    recruiterId?: string;
    expiresAt: string;
    privacySettings?: FieldPrivacySettings;
  }
): Promise<{
  id: string;
  certificateId: string;
  recruiterId: string;
  expiresAt: string;
  privacySettings?: FieldPrivacySettings;
}> {
  const res = await fetch(`${API_BASE_URL}/certificates/${encodeURIComponent(certificateId)}/shares`, {
    method: 'POST',
    headers: await authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(input),
  });
  if (!res.ok) throw new Error(await parseError(res, 'Sharing certificate failed'));
  return await res.json();
}

export async function listCertificateSharesOnBackend(
  certificateId: string
): Promise<ShareGrantRecord[]> {
  const res = await fetch(`${API_BASE_URL}/certificates/${encodeURIComponent(certificateId)}/shares`, {
    method: 'GET',
    headers: await authHeaders(),
  });
  if (!res.ok) throw new Error(await parseError(res, 'Failed to load shares'));
  return (await res.json()) as ShareGrantRecord[];
}

export async function revokeCertificateShareOnBackend(
  certificateId: string,
  shareId: string
): Promise<void> {
  const res = await fetch(
    `${API_BASE_URL}/certificates/${encodeURIComponent(certificateId)}/shares/${encodeURIComponent(shareId)}`,
    {
      method: 'DELETE',
      headers: await authHeaders(),
    }
  );
  if (!res.ok) throw new Error(await parseError(res, 'Failed to revoke share'));
}

export async function fetchCertificatePdfObjectUrl(
  certificateId: string,
  mode: 'owner' | 'shared'
): Promise<string> {
  const path = mode === 'shared' ? 'shared-document' : 'document';
  const res = await fetch(`${API_BASE_URL}/certificates/${encodeURIComponent(certificateId)}/${path}`, {
    method: 'GET',
    headers: await authHeaders(),
  });
  if (!res.ok) throw new Error(await parseError(res, 'Unable to load PDF document'));
  const blob = await res.blob();
  return URL.createObjectURL(blob);
}

/**
 * Computes a real SHA-256 hex digest using the browser Web Crypto API.
 */
export async function computeFileSha256(file: File): Promise<string> {
  const buffer = await file.arrayBuffer();
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  // Deterministic non-crypto fallback only if Web Crypto is unavailable
  const bytes = new Uint8Array(buffer);
  let acc = 0x811c9dc5;
  for (let i = 0; i < bytes.length; i += 1) {
    acc ^= bytes[i];
    acc = Math.imul(acc, 0x01000193);
  }
  return (acc >>> 0).toString(16).padStart(64, '0');
}

async function computeTextSha256(input: string): Promise<string> {
  const encoded = new TextEncoder().encode(input);
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const hashBuffer = await crypto.subtle.digest('SHA-256', encoded);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  return 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
}

const INITIAL_SANDBOX_CERTIFICATES: CertificateRecord[] = [
  {
    id: 'cert-degree-001',
    title: 'B.Tech Computer Science & Engineering Degree',
    documentType: 'Degree',
    issuerName: 'National Institute of Technology (NIT) Pune',
    isTrustedIssuer: true,
    uploadedAt: '2026-08-18T10:15:00.000Z',
    fileName: 'NIT_Pune_BTech_CSE_Degree_2026.pdf',
    sha256Hash:
      '7a9f3e21b84c09d6e4f2a15c8b70d3946e2a1f8c5b4d3e2a1908f7e6d5c4b3a2',
    signatureStatus: 'VALID',
    signatureAlgorithm: 'Ed25519-SHA256',
    blockchainTxHash:
      '0x9b4f21c8a7d6e50134f8c9a2e1d0b7c6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0',
    blockIndex: 1482,
    previousBlockHash:
      '0x3e81a09b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f',
    ledgerMode: 'ETHEREUM_TESTNET',
    revocationStatus: 'ACTIVE',
    fraudRiskScore: 4,
    anomalies: [],
    pdfMetadata: {
      producer: 'NIT Academic ERP Signer v4.2 (iText Core)',
      creator: 'NIT Controller of Examinations',
      createdDate: '2026-06-22T09:30:00.000Z',
      modifiedDate: '2026-06-22T09:30:04.000Z',
      fontCount: 4,
    },
    studentName: 'Sharayu Deshmukh',
    credentialCode: 'NITP-CSE-2026-0419',
    signatureFingerprint: 'ed25519:4f88c219a0e3...91b7e4',
    thresholdSummary: 'Verified First Class with Distinction (CGPA >= 8.5)',
    shareToken: 'CS-VALID-DEGREE-2026',
  },
  {
    id: 'cert-coursera-002',
    title: 'Google Cloud Architecture Specialization (Coursera)',
    documentType: 'Google Cloud',
    issuerName: 'Self-Submitted (Unverified External PDF)',
    isTrustedIssuer: false,
    uploadedAt: '2026-09-05T14:42:00.000Z',
    fileName: 'Coursera_GCP_Architect_Certificate.pdf',
    sha256Hash:
      '3d18c4b9e2057a1f6c8d9e0a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c',
    signatureStatus: 'UNSIGNED',
    signatureAlgorithm: 'NONE (Unsigned Student Submission)',
    blockchainTxHash:
      '0x4c7e12d9b8a7f60312e4d5c6b7a8f9e0d1c2b3a4f5e6d7c8b9a0f1e2d3c4b5a6',
    blockIndex: 1495,
    previousBlockHash:
      '0x9b4f21c8a7d6e50134f8c9a2e1d0b7c6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0',
    ledgerMode: 'LOCAL_SIMULATED',
    revocationStatus: 'ACTIVE',
    fraudRiskScore: 18,
    anomalies: [
      'No registered issuer cryptographic signature attached (student-uploaded file)',
    ],
    pdfMetadata: {
      producer: 'Skia/PDF m124 Google Docs Renderer',
      creator: 'Coursera Certificate Generator',
      createdDate: '2026-08-30T11:12:00.000Z',
      modifiedDate: '2026-08-30T11:12:00.000Z',
      fontCount: 3,
    },
    studentName: 'Sharayu Deshmukh',
    credentialCode: 'COURSERA-GCP-883920',
    signatureFingerprint: 'N/A — Student Self-Submission',
    thresholdSummary: 'Completion Certificate Verified by Student Hash Anchor',
    shareToken: 'CS-UNSIGNED-COURSERA-2026',
  },
  {
    id: 'cert-tampered-003',
    title: 'Semester VI Consolidated Marksheet',
    documentType: 'Marksheet',
    issuerName: 'State Technical Examination Board (Unverified Claim)',
    isTrustedIssuer: false,
    uploadedAt: '2026-10-12T17:20:00.000Z',
    fileName: 'Sem6_Marksheet_Edited_Final.pdf',
    sha256Hash:
      '9f4e2d1c8b7a6958473625140f1e2d3c4b5a69788796a5b4c3d2e1f0a9b8c7d6',
    signatureStatus: 'INVALID',
    signatureAlgorithm: 'RSA-PSS-2048',
    blockchainTxHash:
      '0x1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809',
    blockIndex: 1503,
    previousBlockHash:
      '0x4c7e12d9b8a7f60312e4d5c6b7a8f9e0d1c2b3a4f5e6d7c8b9a0f1e2d3c4b5a6',
    ledgerMode: 'LOCAL_SIMULATED',
    revocationStatus: 'ACTIVE',
    fraudRiskScore: 86,
    anomalies: [
      'PDF Producer metadata indicates Adobe Photoshop CC 24.5 editing software',
      'Modification timestamp occurs 14 months after initial document creation',
      'Abnormal font fragmentation detected (19 embedded font subsets)',
      'Digital signature digest failed validation against claimed issuer key',
    ],
    pdfMetadata: {
      producer: 'Adobe Photoshop CC 24.5 (Windows)',
      creator: 'University ERP Export / Modified via Acrobat Pro',
      createdDate: '2025-07-10T08:05:00.000Z',
      modifiedDate: '2026-09-24T22:41:19.000Z',
      fontCount: 19,
    },
    studentName: 'Sharayu Deshmukh',
    credentialCode: 'STEB-2025-SEM6-7712',
    signatureFingerprint: 'rsa2048:INVALID_DIGEST_00x9a',
    thresholdSummary: 'Flagged for Forensic Inspection',
    shareToken: 'CS-TAMPERED-MARKSHEET-2026',
  },
  {
    id: 'cert-revoked-004',
    title: 'Enterprise Cybersecurity Specialist Bootcamp',
    documentType: 'Professional',
    issuerName: 'Apex Cyber Academy',
    isTrustedIssuer: true,
    uploadedAt: '2026-07-02T09:00:00.000Z',
    fileName: 'Apex_Cyber_Bootcamp_Diploma.pdf',
    sha256Hash:
      '5e8a9c7d6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e',
    signatureStatus: 'VALID',
    signatureAlgorithm: 'Ed25519-SHA256',
    blockchainTxHash:
      '0x8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d7c',
    blockIndex: 1460,
    previousBlockHash:
      '0x00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff',
    ledgerMode: 'ETHEREUM_TESTNET',
    revocationStatus: 'REVOKED',
    fraudRiskScore: 62,
    anomalies: [
      'Credential status is REVOKED on blockchain registry (Notice #REV-2026-091)',
    ],
    pdfMetadata: {
      producer: 'Apex Credential Engine v2.1',
      creator: 'Apex Registrar',
      createdDate: '2026-07-01T16:00:00.000Z',
      modifiedDate: '2026-07-01T16:00:02.000Z',
      fontCount: 5,
    },
    studentName: 'Sharayu Deshmukh',
    credentialCode: 'APEX-SEC-2026-310',
    signatureFingerprint: 'ed25519:91e20a7b...44c1d0',
    thresholdSummary: 'Credential Revoked by Issuing Authority',
    shareToken: 'CS-REVOKED-CRED-2026',
  },
];

function loadSandboxCertificates(): CertificateRecord[] {
  try {
    const raw = localStorage.getItem(SANDBOX_STORAGE_KEY);
    if (!raw) {
      localStorage.setItem(
        SANDBOX_STORAGE_KEY,
        JSON.stringify(INITIAL_SANDBOX_CERTIFICATES)
      );
      return [...INITIAL_SANDBOX_CERTIFICATES];
    }
    const parsed = JSON.parse(raw) as CertificateRecord[];
    if (Array.isArray(parsed) && parsed.length > 0) {
      return parsed;
    }
  } catch {
    // Ignore storage read errors in restricted environments
  }
  return [...INITIAL_SANDBOX_CERTIFICATES];
}

function saveSandboxCertificates(records: CertificateRecord[]): void {
  try {
    localStorage.setItem(SANDBOX_STORAGE_KEY, JSON.stringify(records));
  } catch {
    // Ignore storage write errors
  }
}

function loadSandboxShares(): Record<string, SharePermissionConfig> {
  try {
    const raw = localStorage.getItem(SANDBOX_SHARES_KEY);
    if (raw) {
      return JSON.parse(raw) as Record<string, SharePermissionConfig>;
    }
  } catch {
    // Ignore storage read errors
  }
  return {};
}

function saveSandboxShares(
  shares: Record<string, SharePermissionConfig>
): void {
  try {
    localStorage.setItem(SANDBOX_SHARES_KEY, JSON.stringify(shares));
  } catch {
    // Ignore storage write errors
  }
}

async function inspectUploadedFileMetadata(file: File): Promise<{
  producer: string;
  creator: string;
  createdDate: string;
  modifiedDate: string;
  fontCount: number;
  anomalies: string[];
  fraudRiskScore: number;
}> {
  const nowIso = new Date().toISOString();
  const modifiedIso = file.lastModified
    ? new Date(file.lastModified).toISOString()
    : nowIso;
  let producer = 'Standard PDF / Image Upload';
  let creator = 'Student Local Document';
  const anomalies: string[] = [
    'No registered issuer cryptographic signature attached (student self-submission)',
  ];
  let riskScore = 16;
  let fontCount = 3;

  try {
    const slice = file.slice(0, 65536);
    const text = await slice.text();

    const producerMatch = text.match(/\/Producer\s*\(([^)]{2,80})\)/);
    if (producerMatch?.[1]) {
      producer = producerMatch[1].trim();
    }

    const creatorMatch = text.match(/\/Creator\s*\(([^)]{2,80})\)/);
    if (creatorMatch?.[1]) {
      creator = creatorMatch[1].trim();
    }

    const fontMatches = text.match(/\/Font\b/g);
    if (fontMatches && fontMatches.length > 0) {
      fontCount = Math.min(24, fontMatches.length + 2);
    }

    const lowerMeta = `${producer} ${creator} ${file.name}`.toLowerCase();
    if (
      lowerMeta.includes('photoshop') ||
      lowerMeta.includes('gimp') ||
      lowerMeta.includes('canva') ||
      lowerMeta.includes('edited') ||
      lowerMeta.includes('tamper')
    ) {
      anomalies.push(
        `Suspicious editing tool or filename indicator detected (${producer})`
      );
      riskScore = 74;
    }
  } catch {
    // Binary/image files may not yield readable PDF headers
  }

  return {
    producer,
    creator,
    createdDate: modifiedIso,
    modifiedDate: nowIso,
    fontCount,
    anomalies,
    fraudRiskScore: riskScore,
  };
}

function buildReportFromCertificate(
  cert: CertificateRecord,
  recalculatedHash: string,
  shareConfig?: SharePermissionConfig
): SecurityVerificationReport {
  const hashMatch =
    cert.sha256Hash.toLowerCase() === recalculatedHash.toLowerCase();
  const isRevoked = cert.revocationStatus === 'REVOKED';
  const isTampered = !hashMatch || cert.signatureStatus === 'INVALID';
  const isSuspicious = isTampered || cert.fraudRiskScore >= 50;

  const timestampConsistent =
    Math.abs(
      new Date(cert.pdfMetadata.modifiedDate).getTime() -
        new Date(cert.pdfMetadata.createdDate).getTime()
    ) <
    1000 * 60 * 60 * 24 * 7;

  const riskTier =
    cert.fraudRiskScore >= 75
      ? 'CRITICAL'
      : cert.fraudRiskScore >= 45
        ? 'ELEVATED'
        : cert.fraudRiskScore >= 20
          ? 'MODERATE'
          : 'LOW';

  const selectiveApplied = Boolean(
    shareConfig?.selectiveDisclosureThresholdOnly
  );

  const auditTrail: AuditTrailEntry[] = [
    {
      id: `${cert.id}-log-1`,
      actor: cert.isTrustedIssuer ? cert.issuerName : 'Student Wallet',
      action: cert.isTrustedIssuer
        ? 'Issued & Signed Credential'
        : 'Student Uploaded Self-Submitted Credential',
      timestamp: cert.uploadedAt,
      outcome: cert.isTrustedIssuer ? 'SUCCESS' : 'INFO',
      details: `SHA-256 ${cert.sha256Hash.slice(0, 16)}... computed`,
    },
    {
      id: `${cert.id}-log-2`,
      actor: 'CERTISHIELD Cyber Scanner',
      action: 'PDF Metadata & Anomaly Inspection',
      timestamp: cert.uploadedAt,
      outcome: cert.fraudRiskScore >= 50 ? 'WARNING' : 'SUCCESS',
      details: `Risk Score ${cert.fraudRiskScore}/100 (${cert.anomalies.length} indicator(s))`,
    },
    {
      id: `${cert.id}-log-3`,
      actor: `Blockchain Anchor (${cert.ledgerMode})`,
      action: `Anchored Fingerprint at Block #${cert.blockIndex}`,
      timestamp: cert.uploadedAt,
      outcome: isRevoked ? 'ALERT' : 'SUCCESS',
      details: `Tx ${cert.blockchainTxHash.slice(0, 18)}...`,
    },
    {
      id: `${cert.id}-log-4`,
      actor: 'Recruiter Verification Engine',
      action: 'Byte-Level Hash & Signature Verification',
      timestamp: new Date().toISOString(),
      outcome: isRevoked || !hashMatch ? 'ALERT' : isSuspicious ? 'WARNING' : 'SUCCESS',
      details: hashMatch
        ? 'Registered hash matches inspected payload'
        : 'Hash mismatch detected between inspected bytes and registered record',
    },
  ];

  return {
    certificateId: cert.id,
    title: cert.title,
    documentType: cert.documentType,
    fileName: cert.fileName,
    uploadedAt: cert.uploadedAt,
    studentLabel: selectiveApplied
      ? 'Verified Candidate (Personal Identity Masked)'
      : cert.studentName || 'Sharayu Deshmukh',
    selectiveDisclosureApplied: selectiveApplied,
    thresholdStatement: selectiveApplied
      ? cert.thresholdSummary || 'Meets Verified Qualification Threshold'
      : undefined,
    documentIntegrityStatus: {
      status: !hashMatch
        ? 'SUSPICIOUS_DOCUMENT'
        : isRevoked
          ? 'REVOKED_CREDENTIAL'
          : 'INTEGRITY_VERIFIED',
      verified: hashMatch && !isRevoked,
      summary: hashMatch
        ? 'SHA-256 fingerprint matches the registered byte digest exactly.'
        : 'SHA-256 mismatch: file bytes differ from the registered fingerprint.',
    },
    sha256Hash: {
      registeredHash: cert.sha256Hash,
      recalculatedHash,
    },
    hashComparisonResult: hashMatch ? 'MATCH' : 'MISMATCH',
    digitalSignatureStatus: {
      status: cert.signatureStatus,
      badge:
        cert.signatureStatus === 'VALID'
          ? 'SIGNATURE_VERIFIED'
          : cert.signatureStatus === 'UNSIGNED'
            ? 'UNSIGNED_STUDENT_SUBMISSION'
            : 'SUSPICIOUS_DOCUMENT',
      algorithm: cert.signatureAlgorithm,
      signatureFingerprint:
        cert.signatureFingerprint || 'N/A (Unsigned Student Upload)',
      summary:
        cert.signatureStatus === 'VALID'
          ? `Cryptographic ${cert.signatureAlgorithm} signature verified against registered issuer public key.`
          : cert.signatureStatus === 'UNSIGNED'
            ? 'Uploaded directly by student without an issuer digital signature. Integrity hash is valid, but document is NOT issuer-authenticated.'
            : 'Digital signature check FAILED. Document payload does not match issuer cryptographic signature.',
    },
    issuerTrustStatus: {
      issuerName: cert.issuerName,
      isTrustedIssuer: cert.isTrustedIssuer,
      badge: cert.isTrustedIssuer
        ? 'ISSUER_VERIFIED'
        : 'UNSIGNED_STUDENT_SUBMISSION',
      registryNote: cert.isTrustedIssuer
        ? 'Registered & verified academic/credential authority in CERTISHIELD trust directory.'
        : 'Unregistered or self-submitted origin. Cannot be treated as institution-issued.',
    },
    blockchainRecordStatus: {
      blockIndex: cert.blockIndex,
      currentBlockHash: cert.blockchainTxHash,
      previousBlockHash: cert.previousBlockHash,
      ledgerMode: cert.ledgerMode,
      anchoredAt: cert.uploadedAt,
      chainIntegrity: isRevoked ? 'REVOCATION_RECORDED' : 'ANCHORED',
    },
    pdfMetadataAnalysis: {
      producer: cert.pdfMetadata.producer,
      creator: cert.pdfMetadata.creator,
      createdDate: cert.pdfMetadata.createdDate,
      modifiedDate: cert.pdfMetadata.modifiedDate,
      fontCount: cert.pdfMetadata.fontCount,
      timestampConsistent,
      analysisNote: timestampConsistent
        ? 'Creation and modification timestamps align with standard issuance.'
        : 'Significant delta detected between PDF creation and modification timestamps.',
    },
    documentAnomalyIndicators: {
      count: cert.anomalies.length,
      severity:
        cert.anomalies.length === 0
          ? 'NONE'
          : cert.fraudRiskScore >= 70
            ? 'HIGH'
            : cert.fraudRiskScore >= 35
              ? 'MEDIUM'
              : 'LOW',
      indicators: cert.anomalies,
    },
    aiFraudRiskAssessment: {
      riskScore: hashMatch ? cert.fraudRiskScore : Math.max(cert.fraudRiskScore, 94),
      riskTier: hashMatch ? riskTier : 'CRITICAL',
      badge:
        !hashMatch || cert.fraudRiskScore >= 50
          ? 'SUSPICIOUS_DOCUMENT'
          : cert.signatureStatus === 'UNSIGNED'
            ? 'UNSIGNED_STUDENT_SUBMISSION'
            : 'INTEGRITY_VERIFIED',
      disclaimer:
        'Risk assessment indicator only — not definitive proof of forgery',
      signals: hashMatch
        ? cert.anomalies.length > 0
          ? cert.anomalies
          : ['No metadata, font, or timestamp anomalies detected.']
        : [
            'Byte-level SHA-256 mismatch against anchored fingerprint',
            ...cert.anomalies,
          ],
    },
    revocationStatus: {
      status: cert.revocationStatus,
      badge: isRevoked ? 'REVOKED_CREDENTIAL' : undefined,
      checkedAt: new Date().toISOString(),
      reason: isRevoked
        ? cert.revocationReason ||
          'Formally revoked on the credential ledger by the issuing authority.'
        : undefined,
    },
    auditTrail,
  };
}

export async function getStudentCertificates(): Promise<CertificateRecord[]> {
  try {
    const res = await fetch(`${API_BASE_URL}/certificates/student`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as CertificateRecord[];
    setBackendMode(true);
    return data;
  } catch {
    setBackendMode(false);
    return loadSandboxCertificates();
  }
}

export async function uploadCertificate(
  payload: UploadCertificatePayload
): Promise<CertificateRecord> {
  const formData = new FormData();
  formData.append('file', payload.file);
  formData.append('documentType', payload.documentType);
  if (payload.title) formData.append('title', payload.title);
  if (payload.issuerName) formData.append('issuerName', payload.issuerName);

  try {
    const res = await fetch(`${API_BASE_URL}/certificates/upload`, {
      method: 'POST',
      body: formData,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as CertificateRecord;
    setBackendMode(true);
    return data;
  } catch {
    setBackendMode(false);
    const records = loadSandboxCertificates();
    const sha256Hash = await computeFileSha256(payload.file);
    const meta = await inspectUploadedFileMetadata(payload.file);
    const latestBlock = records.reduce(
      (max, item) => (item.blockIndex > max ? item.blockIndex : max),
      1500
    );
    const previousBlockHash =
      records[0]?.blockchainTxHash ||
      '0x9b4f21c8a7d6e50134f8c9a2e1d0b7c6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0';
    const txSeed = await computeTextSha256(
      `${sha256Hash}-${Date.now()}-${latestBlock + 1}`
    );
    const newId = `cert-student-${Date.now().toString(36)}`;
    const shareToken = `CS-STU-${Math.random()
      .toString(36)
      .slice(2, 8)
      .toUpperCase()}`;

    const cleanTitle =
      payload.title?.trim() ||
      payload.file.name.replace(/\.[^/.]+$/, '').replace(/[_-]+/g, ' ');

    const newRecord: CertificateRecord = {
      id: newId,
      title: cleanTitle,
      documentType: payload.documentType as DocumentType,
      issuerName:
        payload.issuerName?.trim() ||
        'Self-Submitted by Student (Unsigned Upload)',
      isTrustedIssuer: false,
      uploadedAt: new Date().toISOString(),
      fileName: payload.file.name,
      sha256Hash,
      signatureStatus: 'UNSIGNED',
      signatureAlgorithm: 'NONE (Unsigned Student Submission)',
      blockchainTxHash: `0x${txSeed}`,
      blockIndex: latestBlock + 1,
      previousBlockHash,
      ledgerMode: 'LOCAL_SIMULATED',
      revocationStatus: 'ACTIVE',
      fraudRiskScore: meta.fraudRiskScore,
      anomalies: meta.anomalies,
      pdfMetadata: {
        producer: meta.producer,
        creator: meta.creator,
        createdDate: meta.createdDate,
        modifiedDate: meta.modifiedDate,
        fontCount: meta.fontCount,
      },
      studentName: 'Sharayu Deshmukh',
      credentialCode: `STU-${newId.slice(-6).toUpperCase()}`,
      signatureFingerprint: 'N/A — Student Self-Submission',
      thresholdSummary: 'Student-uploaded credential hash anchored on ledger',
      shareToken,
    };

    const updated = [newRecord, ...records];
    saveSandboxCertificates(updated);
    return newRecord;
  }
}

export async function createShareConfig(
  certificateId: string,
  options: {
    discloseFullDetails: boolean;
    selectiveDisclosureThresholdOnly: boolean;
    expiresAt: string;
    hidePersonalAddress?: boolean;
    hidePhoneNumber?: boolean;
  }
): Promise<SharePermissionConfig> {
  try {
    const res = await fetch(
      `${API_BASE_URL}/certificates/${encodeURIComponent(certificateId)}/share`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(options),
      }
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as SharePermissionConfig;
    setBackendMode(true);
    return data;
  } catch {
    setBackendMode(false);
    const records = loadSandboxCertificates();
    const record = records.find((r) => r.id === certificateId);
    const shareToken =
      record?.shareToken ||
      `CS-SHR-${certificateId.slice(-6).toUpperCase()}-${Math.random()
        .toString(36)
        .slice(2, 6)
        .toUpperCase()}`;

    const qrPayload = JSON.stringify({
      protocol: 'CERTISHIELD-v1',
      certificateId,
      shareToken,
      sha256: record?.sha256Hash || '',
      selectiveDisclosure: options.selectiveDisclosureThresholdOnly,
      expiresAt: options.expiresAt,
    });

    const config: SharePermissionConfig = {
      certificateId,
      shareToken,
      qrPayload,
      discloseFullDetails: options.discloseFullDetails,
      selectiveDisclosureThresholdOnly:
        options.selectiveDisclosureThresholdOnly,
      expiresAt: options.expiresAt,
      hidePersonalAddress: options.hidePersonalAddress,
      hidePhoneNumber: options.hidePhoneNumber,
    };

    const shares = loadSandboxShares();
    shares[shareToken.toUpperCase()] = config;
    shares[certificateId] = config;
    saveSandboxShares(shares);

    return config;
  }
}

function resolveSandboxQuery(query: string): {
  record: CertificateRecord | undefined;
  shareConfig?: SharePermissionConfig;
} {
  const trimmed = query.trim();
  const records = loadSandboxCertificates();
  const shares = loadSandboxShares();

  // Handle pasted JSON QR payloads
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed) as {
        certificateId?: string;
        shareToken?: string;
        sha256?: string;
      };
      const found = records.find(
        (r) =>
          (parsed.certificateId && r.id === parsed.certificateId) ||
          (parsed.shareToken &&
            r.shareToken?.toLowerCase() === parsed.shareToken.toLowerCase()) ||
          (parsed.sha256 &&
            r.sha256Hash.toLowerCase() === parsed.sha256.toLowerCase())
      );
      const share =
        (parsed.shareToken && shares[parsed.shareToken.toUpperCase()]) ||
        (found && shares[found.id]);
      return { record: found, shareConfig: share };
    } catch {
      // Fall through to string matching
    }
  }

  const normalized = trimmed.toLowerCase();
  const presetAliases: Record<string, string> = {
    'valid-degree': 'cert-degree-001',
    'unsigned-coursera': 'cert-coursera-002',
    'tampered-marksheet': 'cert-tampered-003',
    'revoked-credential': 'cert-revoked-004',
  };

  const aliasId = presetAliases[normalized];
  const matchedShare =
    shares[trimmed.toUpperCase()] ||
    (aliasId ? shares[aliasId] : undefined);

  const record = records.find(
    (r) =>
      r.id.toLowerCase() === (aliasId || normalized) ||
      r.shareToken?.toLowerCase() === normalized ||
      r.sha256Hash.toLowerCase() === normalized ||
      r.credentialCode?.toLowerCase() === normalized ||
      (matchedShare && r.id === matchedShare.certificateId)
  );

  return {
    record,
    shareConfig: matchedShare || (record ? shares[record.id] : undefined),
  };
}

export async function getVerificationReport(
  query: string
): Promise<SecurityVerificationReport> {
  try {
    const res = await fetch(
      `${API_BASE_URL}/verify/report/${encodeURIComponent(query.trim())}`
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as SecurityVerificationReport;
    setBackendMode(true);
    return data;
  } catch {
    setBackendMode(false);
    const { record, shareConfig } = resolveSandboxQuery(query);
    if (!record) {
      throw new Error(
        `No credential record found for token or hash "${query}". Try a preset button or upload a PDF for byte-level verification.`
      );
    }
    return buildReportFromCertificate(record, record.sha256Hash, shareConfig);
  }
}

export async function verifyFile(
  file: File,
  referenceQuery?: string
): Promise<SecurityVerificationReport> {
  const formData = new FormData();
  formData.append('file', file);
  if (referenceQuery?.trim()) {
    formData.append('query', referenceQuery.trim());
  }

  try {
    const res = await fetch(`${API_BASE_URL}/verify/file`, {
      method: 'POST',
      body: formData,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as SecurityVerificationReport;
    setBackendMode(true);
    return data;
  } catch {
    setBackendMode(false);
    const recalculatedHash = await computeFileSha256(file);
    const records = loadSandboxCertificates();

    // 1. If recruiter specified a reference token/ID, compare uploaded bytes directly against it
    if (referenceQuery?.trim()) {
      const { record, shareConfig } = resolveSandboxQuery(referenceQuery);
      if (record) {
        return buildReportFromCertificate(
          record,
          recalculatedHash,
          shareConfig
        );
      }
    }

    // 2. Otherwise search registry for an exact SHA-256 byte match
    const exactMatch = records.find(
      (r) => r.sha256Hash.toLowerCase() === recalculatedHash.toLowerCase()
    );
    if (exactMatch) {
      return buildReportFromCertificate(exactMatch, recalculatedHash);
    }

    // 3. No exact match — check if filename corresponds to a registered record (simulating 1-byte tampering)
    const nameMatch = records.find(
      (r) => r.fileName.toLowerCase() === file.name.toLowerCase()
    );
    if (nameMatch) {
      return buildReportFromCertificate(nameMatch, recalculatedHash);
    }

    // 4. Completely unregistered file — return a clear MISMATCH forensic report
    const meta = await inspectUploadedFileMetadata(file);
    const unregisteredCert: CertificateRecord = {
      id: 'unregistered-file-scan',
      title: file.name,
      documentType: 'Professional',
      issuerName: 'Unregistered / Not Found in CERTISHIELD Ledger',
      isTrustedIssuer: false,
      uploadedAt: new Date().toISOString(),
      fileName: file.name,
      sha256Hash:
        '0000000000000000000000000000000000000000000000000000000000000000',
      signatureStatus: 'INVALID',
      signatureAlgorithm: 'NONE',
      blockchainTxHash: 'NOT_ANCHORED',
      blockIndex: 0,
      previousBlockHash: '0x0',
      ledgerMode: 'LOCAL_SIMULATED',
      revocationStatus: 'ACTIVE',
      fraudRiskScore: Math.max(meta.fraudRiskScore, 78),
      anomalies: [
        'Recalculated SHA-256 hash does not match any registered credential in the ledger',
        ...meta.anomalies,
      ],
      pdfMetadata: {
        producer: meta.producer,
        creator: meta.creator,
        createdDate: meta.createdDate,
        modifiedDate: meta.modifiedDate,
        fontCount: meta.fontCount,
      },
      studentName: 'Unknown Candidate',
      signatureFingerprint: 'NONE',
    };

    return buildReportFromCertificate(unregisteredCert, recalculatedHash);
  }
}

const DEFAULT_ISSUER_PROFILE: IssuerOrganizationProfile = {
  organizationId: 'ORG-CEC-2026-01',
  name: 'Canara Engineering College',
  domain: 'canaraengineering.in',
  registrationNumber: 'VTU-AFF-4CB-2001',
  approvalStatus: 'APPROVED_TRUSTED_ISSUER',
  keyAlgorithm: 'Ed25519',
  publicKeyPem: `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA9xK4mN7pQrT8vW2zX1cB6nM0kL5jH3gF2dS8aP4wQ1Y=
-----END PUBLIC KEY-----`,
  keyFingerprint: 'ed25519:cec9a4f812b0e73c44d19a6f082b71e5',
  keyRegisteredAt: '2026-06-01T09:00:00.000Z',
};

const INITIAL_ISSUER_AUDIT_FEED: IssuerAuditEvent[] = [
  {
    id: 'audit-init-1',
    actor: 'University Admin (Canara Engineering College)',
    action: 'Registered Ed25519 Institutional Verification Public Key',
    targetCertificate: 'ORG-CEC-2026-01',
    timestamp: '2026-06-01T09:00:00.000Z',
    outcome: 'SUCCESS',
  },
  {
    id: 'audit-init-2',
    actor: 'National Institute of Technology (NIT) Pune',
    action: 'Issued & Signed B.Tech CSE Degree',
    targetCertificate: 'cert-degree-001 (CS-VALID-DEGREE-2026)',
    timestamp: '2026-08-18T10:15:00.000Z',
    outcome: 'SUCCESS',
  },
  {
    id: 'audit-init-3',
    actor: 'Apex Cyber Academy',
    action: 'Revoked Credential (#REV-2026-091)',
    targetCertificate: 'cert-revoked-004 (CS-REVOKED-CRED-2026)',
    timestamp: '2026-09-14T11:30:00.000Z',
    outcome: 'ALERT',
  },
];

function loadIssuerProfile(): IssuerOrganizationProfile {
  try {
    const raw = localStorage.getItem(SANDBOX_ISSUER_KEY);
    if (raw) {
      return JSON.parse(raw) as IssuerOrganizationProfile;
    }
    localStorage.setItem(
      SANDBOX_ISSUER_KEY,
      JSON.stringify(DEFAULT_ISSUER_PROFILE)
    );
  } catch {
    // Ignore storage read errors
  }
  return { ...DEFAULT_ISSUER_PROFILE };
}

function saveIssuerProfile(profile: IssuerOrganizationProfile): void {
  try {
    localStorage.setItem(SANDBOX_ISSUER_KEY, JSON.stringify(profile));
  } catch {
    // Ignore storage write errors
  }
}

function loadIssuerAuditFeed(): IssuerAuditEvent[] {
  try {
    const raw = localStorage.getItem(SANDBOX_ISSUER_AUDIT_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as IssuerAuditEvent[];
      if (Array.isArray(parsed)) return parsed;
    }
    localStorage.setItem(
      SANDBOX_ISSUER_AUDIT_KEY,
      JSON.stringify(INITIAL_ISSUER_AUDIT_FEED)
    );
  } catch {
    // Ignore storage read errors
  }
  return [...INITIAL_ISSUER_AUDIT_FEED];
}

function appendIssuerAuditEvent(
  event: Omit<IssuerAuditEvent, 'id' | 'timestamp'>
): IssuerAuditEvent[] {
  const existing = loadIssuerAuditFeed();
  const entry: IssuerAuditEvent = {
    ...event,
    id: `audit-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    timestamp: new Date().toISOString(),
  };
  const next = [entry, ...existing];
  try {
    localStorage.setItem(SANDBOX_ISSUER_AUDIT_KEY, JSON.stringify(next));
  } catch {
    // Ignore storage write errors
  }
  return next;
}

export async function getIssuerProfile(): Promise<IssuerOrganizationProfile> {
  try {
    const res = await fetch(`${API_BASE_URL}/issuers/organization`, {
      headers: await authHeaders(),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as IssuerOrganizationProfile;
    setBackendMode(true);
    return data;
  } catch {
    setBackendMode(false);
    return loadIssuerProfile();
  }
}

export async function registerIssuerOrganization(input: {
  name: string;
  domain: string;
  registrationNumber: string;
  approvalStatus?: IssuerApprovalStatus;
}): Promise<IssuerOrganizationProfile> {
  try {
    const res = await fetch(`${API_BASE_URL}/issuer/organization`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as IssuerOrganizationProfile;
    setBackendMode(true);
    return data;
  } catch {
    setBackendMode(false);
    const current = loadIssuerProfile();
    const updated: IssuerOrganizationProfile = {
      ...current,
      organizationId: `ORG-${input.name
        .replace(/[^A-Za-z]/g, '')
        .slice(0, 4)
        .toUpperCase()}-2026-${Math.floor(10 + Math.random() * 89)}`,
      name: input.name.trim(),
      domain: input.domain.trim(),
      registrationNumber: input.registrationNumber.trim(),
      approvalStatus: input.approvalStatus || 'PENDING_SUPER_ADMIN_APPROVAL',
    };
    saveIssuerProfile(updated);
    appendIssuerAuditEvent({
      actor: `Organization Registrar (${updated.name})`,
      action: `Registered Institution (${updated.approvalStatus})`,
      targetCertificate: updated.organizationId,
      outcome:
        updated.approvalStatus === 'APPROVED_TRUSTED_ISSUER'
          ? 'SUCCESS'
          : 'INFO',
    });
    return updated;
  }
}

export async function setIssuerApprovalStatus(
  status: IssuerApprovalStatus
): Promise<IssuerOrganizationProfile> {
  const current = loadIssuerProfile();
  const updated: IssuerOrganizationProfile = {
    ...current,
    approvalStatus: status,
  };
  saveIssuerProfile(updated);
  appendIssuerAuditEvent({
    actor: 'CERTISHIELD Super Admin Governance',
    action: `Updated Organization Status to ${status}`,
    targetCertificate: updated.organizationId,
    outcome: status === 'APPROVED_TRUSTED_ISSUER' ? 'SUCCESS' : 'WARNING',
  });
  return updated;
}

export async function rotateIssuerPublicKey(
  algorithm: KeyAlgorithm
): Promise<IssuerOrganizationProfile> {
  try {
    const res = await fetch(`${API_BASE_URL}/issuer/keys`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ algorithm }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as IssuerOrganizationProfile;
    setBackendMode(true);
    return data;
  } catch {
    setBackendMode(false);
    const current = loadIssuerProfile();
    const seed = await computeTextSha256(
      `${current.organizationId}-${algorithm}-${Date.now()}`
    );
    const b64Preview = btoa(seed.slice(0, 42)).replace(/=+$/, '');
    const publicKeyPem =
      algorithm === 'Ed25519'
        ? `-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA${b64Preview.slice(0, 44)}=\n-----END PUBLIC KEY-----`
        : `-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA${b64Preview}\n${b64Preview.split('').reverse().join('')}IDAQAB\n-----END PUBLIC KEY-----`;

    const updated: IssuerOrganizationProfile = {
      ...current,
      keyAlgorithm: algorithm,
      publicKeyPem,
      keyFingerprint: `${algorithm.toLowerCase()}:${seed.slice(0, 32)}`,
      keyRegisteredAt: new Date().toISOString(),
    };
    saveIssuerProfile(updated);
    appendIssuerAuditEvent({
      actor: `University Admin (${updated.name})`,
      action: `Generated & Registered ${algorithm} Public Verification Key`,
      targetCertificate: updated.keyFingerprint.slice(0, 26),
      outcome: 'SUCCESS',
    });
    return updated;
  }
}

export async function getIssuerIssuedCertificates(): Promise<
  CertificateRecord[]
> {
  try {
    const res = await fetch(`${API_BASE_URL}/issuers/certificates`, {
      headers: await authHeaders(),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as CertificateRecord[];
    setBackendMode(true);
    return data;
  } catch {
    setBackendMode(false);
    const records = loadSandboxCertificates();
    return records.filter(
      (r) => r.isTrustedIssuer || r.signatureStatus === 'VALID'
    );
  }
}

export async function getIssuerAuditFeed(): Promise<IssuerAuditEvent[]> {
  try {
    const res = await fetch(`${API_BASE_URL}/issuers/audit`, {
      headers: await authHeaders(),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as IssuerAuditEvent[];
    setBackendMode(true);
    return data;
  } catch {
    setBackendMode(false);
    return loadIssuerAuditFeed();
  }
}

export async function issueOfficialCertificate(
  payload: IssueOfficialCertificatePayload
): Promise<CertificateRecord> {
  const formData = new FormData();
  formData.append('studentName', payload.studentName);
  formData.append('studentUsn', payload.studentUsn);
  formData.append('title', payload.title);
  formData.append('documentType', payload.documentType);
  formData.append('cgpaOrGrade', payload.cgpaOrGrade);
  formData.append('file', payload.file);

  try {
    const res = await fetch(`${API_BASE_URL}/issuer/certificates/issue`, {
      method: 'POST',
      body: formData,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as CertificateRecord;
    setBackendMode(true);
    return data;
  } catch {
    setBackendMode(false);
    const issuer = loadIssuerProfile();
    const records = loadSandboxCertificates();
    const sha256Hash = await computeFileSha256(payload.file);
    const latestBlock = records.reduce(
      (max, item) => (item.blockIndex > max ? item.blockIndex : max),
      1500
    );
    const previousBlockHash =
      records[0]?.blockchainTxHash ||
      '0x9b4f21c8a7d6e50134f8c9a2e1d0b7c6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0';
    const txSeed = await computeTextSha256(
      `${sha256Hash}-${payload.studentUsn}-${Date.now()}`
    );
    const sigSeed = await computeTextSha256(
      `${issuer.keyFingerprint}-${sha256Hash}`
    );
    const nowIso = new Date().toISOString();
    const newId = `cert-issued-${Date.now().toString(36)}`;
    const shareToken = `CS-ISS-${payload.studentUsn
      .replace(/[^A-Za-z0-9]/g, '')
      .slice(-4)
      .toUpperCase()}-${Math.random().toString(36).slice(2, 6).toUpperCase()}`;

    const sigAlgoLabel =
      issuer.keyAlgorithm === 'RSA-2048' ? 'RSA-PSS-2048' : 'Ed25519-SHA256';
    const isApproved = issuer.approvalStatus === 'APPROVED_TRUSTED_ISSUER';

    const issuedRecord: CertificateRecord = {
      id: newId,
      title: payload.title.trim(),
      documentType: payload.documentType,
      issuerName: issuer.name,
      isTrustedIssuer: isApproved,
      uploadedAt: nowIso,
      fileName: payload.file.name,
      sha256Hash,
      signatureStatus: 'VALID',
      signatureAlgorithm: sigAlgoLabel,
      blockchainTxHash: `0x${txSeed}`,
      blockIndex: latestBlock + 1,
      previousBlockHash,
      ledgerMode: 'ETHEREUM_TESTNET',
      revocationStatus: 'ACTIVE',
      fraudRiskScore: 2,
      anomalies: [],
      pdfMetadata: {
        producer: `${issuer.name} Official Credential Signer`,
        creator: `Registrar (${issuer.organizationId})`,
        createdDate: nowIso,
        modifiedDate: nowIso,
        fontCount: 4,
      },
      studentName: payload.studentName.trim(),
      studentUsn: payload.studentUsn.trim().toUpperCase(),
      cgpaOrGrade: payload.cgpaOrGrade.trim(),
      credentialCode: `${issuer.organizationId}-${payload.studentUsn
        .trim()
        .toUpperCase()}`,
      signatureFingerprint: `${issuer.keyAlgorithm.toLowerCase()}:${sigSeed.slice(0, 14)}...${sigSeed.slice(-6)}`,
      thresholdSummary: payload.cgpaOrGrade.trim()
        ? `Officially Verified (${payload.cgpaOrGrade.trim()}) by ${issuer.name}`
        : `Officially Issued & Signed by ${issuer.name}`,
      shareToken,
    };

    const updatedRecords = [issuedRecord, ...records];
    saveSandboxCertificates(updatedRecords);

    appendIssuerAuditEvent({
      actor: `University Admin (${issuer.name})`,
      action: `Issued & Signed (${issuer.keyAlgorithm}) Credential for ${issuedRecord.studentName} (${issuedRecord.studentUsn})`,
      targetCertificate: `${issuedRecord.title} • ${issuedRecord.shareToken}`,
      outcome: 'SUCCESS',
    });

    return issuedRecord;
  }
}

export async function revokeCertificate(
  certificateId: string,
  reason: string
): Promise<CertificateRecord> {
  try {
    const res = await fetch(
      `${API_BASE_URL}/issuer/certificates/${encodeURIComponent(certificateId)}/revoke`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason }),
      }
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as CertificateRecord;
    setBackendMode(true);
    return data;
  } catch {
    setBackendMode(false);
    const records = loadSandboxCertificates();
    const index = records.findIndex((r) => r.id === certificateId);
    if (index === -1) {
      throw new Error(`Certificate "${certificateId}" not found.`);
    }

    const existing = records[index];
    const cleanReason =
      reason.trim() || 'Administrative revocation by issuing authority';
    const revocationAnomaly = `Credential revoked by ${existing.issuerName}: ${cleanReason}`;

    const updatedCert: CertificateRecord = {
      ...existing,
      revocationStatus: 'REVOKED',
      revocationReason: cleanReason,
      revokedAt: new Date().toISOString(),
      fraudRiskScore: Math.max(existing.fraudRiskScore, 65),
      anomalies: existing.anomalies.includes(revocationAnomaly)
        ? existing.anomalies
        : [revocationAnomaly, ...existing.anomalies],
    };

    const nextRecords = [...records];
    nextRecords[index] = updatedCert;
    saveSandboxCertificates(nextRecords);

    appendIssuerAuditEvent({
      actor: `University Admin (${existing.issuerName})`,
      action: `Revoked Credential (${cleanReason})`,
      targetCertificate: `${existing.title} (${existing.id})`,
      outcome: 'ALERT',
    });

    return updatedCert;
  }
}
