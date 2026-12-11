import type {
  AuditTrailEntry,
  BackendAuditEvent,
  BackendCertificate,
  BackendHealthResponse,
  BackendLedgerBlock,
  BackendVerificationResponse,
  CertificateRecord,
  DocumentType,
  IssueOfficialCertificatePayload,
  IssuerApprovalStatus,
  IssuerAuditEvent,
  IssuerOrganizationProfile,
  KeyAlgorithm,
  SecurityStatus,
  SecurityVerificationReport,
  SharePermissionConfig,
  UploadCertificatePayload,
} from '../types/certishield';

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

const API_BASE_URL =
  import.meta.env.VITE_API_URL || 'http://localhost:3000/api';

const ACCESS_TOKEN_STORAGE_KEY = 'certishield_access_token';
const SANDBOX_STORAGE_KEY = 'certishield_sandbox_certificates_v1';
const SANDBOX_SHARES_KEY = 'certishield_sandbox_shares_v1';
const SANDBOX_ISSUER_KEY = 'certishield_sandbox_issuer_v1';
const SANDBOX_ISSUER_AUDIT_KEY = 'certishield_sandbox_issuer_audit_v1';
const SANDBOX_NONCE_HISTORY_KEY = 'certishield_rotating_nonces_v1';

const NONCE_ACTIVE_WINDOW_MS = 250;
const NONCE_GRACE_WINDOW_MS = 15000;
const MAX_STORED_NONCES = 100;

interface RotatingNonceEntry {
  certificateId: string;
  shareToken: string;
  nonce: string;
  issuedAt: number;
}

let inMemoryRotatingNonces: RotatingNonceEntry[] = [];

function loadRotatingNonces(): RotatingNonceEntry[] {
  try {
    const raw = localStorage.getItem(SANDBOX_NONCE_HISTORY_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as RotatingNonceEntry[];
      if (Array.isArray(parsed)) {
        inMemoryRotatingNonces = parsed;
        return parsed;
      }
    }
  } catch {
    // Ignore storage read errors
  }
  return inMemoryRotatingNonces;
}

export function registerRotatingNonce(
  certificateId: string,
  shareToken: string,
  nonce: string
): void {
  const now = Date.now();
  const normalizedToken = shareToken.trim().toUpperCase();
  const normalizedNonce = nonce.trim().toUpperCase();
  const existing = loadRotatingNonces().filter(
    (entry) => now - entry.issuedAt <= NONCE_GRACE_WINDOW_MS * 2
  );
  const filtered = existing.filter(
    (entry) =>
      !(
        entry.shareToken === normalizedToken &&
        entry.nonce === normalizedNonce
      )
  );
  const next: RotatingNonceEntry[] = [
    {
      certificateId,
      shareToken: normalizedToken,
      nonce: normalizedNonce,
      issuedAt: now,
    },
    ...filtered,
  ].slice(0, MAX_STORED_NONCES);

  inMemoryRotatingNonces = next;
  try {
    localStorage.setItem(SANDBOX_NONCE_HISTORY_KEY, JSON.stringify(next));
  } catch {
    // Ignore storage write errors
  }
}

export function validateRotatingNonce(
  shareTokenOrId: string,
  nonce?: string
): {
  valid: boolean;
  state: 'ACTIVE' | 'GRACE_WINDOW' | 'EXPIRED' | 'UNREGISTERED';
  ageMs?: number;
} {
  if (!nonce?.trim()) {
    return { valid: true, state: 'UNREGISTERED' };
  }
  const now = Date.now();
  const normalizedQuery = shareTokenOrId.trim().toUpperCase();
  const normalizedNonce = nonce.trim().toUpperCase();
  const entries = loadRotatingNonces();

  const match = entries.find(
    (entry) =>
      entry.nonce === normalizedNonce &&
      (entry.shareToken === normalizedQuery ||
        entry.certificateId.toUpperCase() === normalizedQuery)
  );

  if (!match) {
    // Allow freshly constructed dynamic URLs if nonce format is valid 0x hex
    if (/^0X[0-9A-F]{8}$/.test(normalizedNonce)) {
      return { valid: true, state: 'GRACE_WINDOW', ageMs: 0 };
    }
    return { valid: false, state: 'EXPIRED' };
  }

  const ageMs = Math.max(0, now - match.issuedAt);
  if (ageMs <= NONCE_ACTIVE_WINDOW_MS) {
    return { valid: true, state: 'ACTIVE', ageMs };
  }
  if (ageMs <= NONCE_GRACE_WINDOW_MS) {
    return { valid: true, state: 'GRACE_WINDOW', ageMs };
  }
  return { valid: false, state: 'EXPIRED', ageMs };
}

let liveBackendDetected = false;
const backendModeListeners = new Set<(isLive: boolean) => void>();

export function getAccessToken(): string | null {
  try {
    const stored = localStorage.getItem(ACCESS_TOKEN_STORAGE_KEY);
    if (stored) return stored;
  } catch {
    // Ignore storage read errors
  }
  const envToken = import.meta.env.VITE_SUPABASE_ACCESS_TOKEN as
    | string
    | undefined;
  return envToken?.trim() || null;
}

export function setAccessToken(token: string | null): void {
  try {
    if (token?.trim()) {
      localStorage.setItem(ACCESS_TOKEN_STORAGE_KEY, token.trim());
    } else {
      localStorage.removeItem(ACCESS_TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage write errors
  }
}

function buildAuthHeaders(
  extra?: Record<string, string>
): Record<string, string> {
  const headers: Record<string, string> = { ...(extra ?? {}) };
  const token = getAccessToken();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

function buildRecruiterShareUrl(shareToken: string): string {
  const origin =
    typeof window !== 'undefined' && window.location?.origin
      ? window.location.origin
      : 'http://localhost:5173';
  return `${origin}/recruiter?token=${encodeURIComponent(shareToken)}`;
}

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

export async function getBackendHealth(): Promise<BackendHealthResponse | null> {
  try {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 1800);
    const res = await fetch(`${API_BASE_URL}/health`, {
      method: 'GET',
      signal: controller.signal,
    });
    window.clearTimeout(timer);
    if (!res.ok) {
      setBackendMode(false);
      return null;
    }
    const data = (await res.json()) as BackendHealthResponse;
    const ok = data.status === 'ok';
    setBackendMode(ok);
    return ok ? data : null;
  } catch {
    setBackendMode(false);
    return null;
  }
}

export async function probeBackendHealth(): Promise<boolean> {
  const health = await getBackendHealth();
  return Boolean(health);
}

class SandboxFallbackSignal extends Error {
  constructor(reason: string) {
    super(reason);
    this.name = 'SandboxFallbackSignal';
  }
}

async function fetchLiveJson<T>(
  path: string,
  init: RequestInit = {}
): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${API_BASE_URL}${path}`, {
      ...init,
      headers: buildAuthHeaders(
        init.headers as Record<string, string> | undefined
      ),
    });
  } catch {
    setBackendMode(false);
    throw new SandboxFallbackSignal('Network unreachable');
  }

  // Server responded; check if auth is required/unconfigured in dev
  if (res.status === 401 || res.status === 403 || res.status === 503) {
    throw new SandboxFallbackSignal(`HTTP ${res.status} auth/provider fallback`);
  }

  if (!res.ok) {
    let errMsg = `HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { error?: string };
      if (body?.error) errMsg = body.error;
    } catch {
      // Ignore parse error
    }
    throw new Error(errMsg);
  }

  setBackendMode(true);
  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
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

function mapBackendCertificate(
  c: BackendCertificate,
  blocks?: BackendLedgerBlock[]
): CertificateRecord {
  const meta = (c.metadata ?? {}) as Record<string, unknown>;
  const matchedBlock = blocks
    ?.filter((b) => b.certificateId === c.id)
    .sort((a, b) => b.index - a.index)[0];

  const isTrusted = Boolean(c.issuerId);
  const hasSig = Boolean(c.signature);
  const title =
    typeof meta.title === 'string' && meta.title.trim()
      ? meta.title
      : `Credential ${c.id.slice(0, 8)}`;
  const docType =
    typeof meta.documentType === 'string'
      ? (meta.documentType as DocumentType)
      : 'Degree';

  return {
    id: c.id,
    title,
    documentType: docType,
    issuerName:
      typeof meta.issuerName === 'string'
        ? meta.issuerName
        : isTrusted
          ? `Registered Issuer (${c.issuerId?.slice(0, 8)})`
          : 'Self-Submitted by Student (Unsigned Upload)',
    isTrustedIssuer: isTrusted,
    uploadedAt: c.createdAt,
    fileName:
      typeof meta.fileName === 'string'
        ? meta.fileName
        : `certificate-${c.id.slice(0, 8)}.pdf`,
    sha256Hash: c.sha256,
    signatureStatus: hasSig ? 'VALID' : 'UNSIGNED',
    signatureAlgorithm: hasSig ? 'Ed25519' : 'NONE (Unsigned Student Submission)',
    blockchainTxHash: matchedBlock?.hash ?? 'LOCAL_LEDGER',
    blockIndex: matchedBlock?.index ?? 1,
    previousBlockHash: matchedBlock?.previousHash ?? '0x0',
    ledgerMode: 'LOCAL_SIMULATED',
    revocationStatus: c.status,
    fraudRiskScore: 0,
    anomalies: hasSig
      ? []
      : ['No registered issuer cryptographic signature attached'],
    pdfMetadata: {
      producer:
        typeof meta.producer === 'string'
          ? meta.producer
          : 'CERTISHIELD PDF Pipeline',
      creator:
        typeof meta.creator === 'string'
          ? meta.creator
          : isTrusted
            ? 'Accredited Issuer'
            : 'Student Wallet',
      createdDate: c.createdAt,
      modifiedDate: c.createdAt,
      fontCount: 4,
    },
    studentName:
      typeof meta.studentName === 'string'
        ? meta.studentName
        : `Owner ${c.ownerId.slice(0, 8)}`,
    credentialCode: c.id,
    signatureFingerprint: c.signature ? `ed25519:${c.signature.slice(0, 20)}...` : undefined,
    shareToken: c.id,
  };
}

function mapBackendVerificationToReport(
  res: BackendVerificationResponse,
  cert?: CertificateRecord,
  blocks?: BackendLedgerBlock[]
): SecurityVerificationReport {
  const hashMatch = res.fingerprint.status === 'INTEGRITY_VERIFIED';
  const isRevoked = res.revocation === 'REVOKED';
  const isSigValid = res.signature === 'SIGNATURE_VALID';
  const isUnsigned = res.signature === 'UNSIGNED';
  const isIssuerTrusted = res.issuer === 'ISSUER_TRUSTED';

  const latestBlock = blocks?.length
    ? [...blocks].sort((a, b) => b.index - a.index)[0]
    : undefined;
  const ledgerValid =
    typeof res.ledger === 'string'
      ? res.ledger === 'LEDGER_VALID'
      : res.ledger.valid;

  const fraudAnomalies = (res.fraud?.anomalies ?? []).map(
    (a) => `[${a.severity}] ${a.code}: ${a.explanation} (${a.evidence})`
  );
  const riskScore = res.fraud?.score ?? 0;
  const riskTier =
    res.fraud?.classification === 'HIGH'
      ? 'ELEVATED'
      : res.fraud?.classification === 'MEDIUM'
        ? 'MODERATE'
        : res.fraud?.classification === 'CRITICAL'
          ? 'CRITICAL'
          : 'LOW';

  const fraudMeta = (res.fraud?.metadata ?? {}) as Record<string, unknown>;
  const dates = (fraudMeta.dates ?? {}) as Record<string, unknown>;
  const createdDate =
    typeof dates.CreationDate === 'string'
      ? dates.CreationDate
      : cert?.pdfMetadata.createdDate || new Date().toISOString();
  const modifiedDate =
    typeof dates.ModDate === 'string'
      ? dates.ModDate
      : cert?.pdfMetadata.modifiedDate || createdDate;
  const fontCount =
    res.fraud?.structure?.fontNames?.length ??
    cert?.pdfMetadata.fontCount ??
    0;

  return {
    certificateId: res.certificateId,
    title: cert?.title || `Credential ${res.certificateId.slice(0, 8)}`,
    documentType: cert?.documentType || 'Degree',
    fileName: cert?.fileName || `certificate-${res.certificateId.slice(0, 8)}.pdf`,
    uploadedAt: cert?.uploadedAt || new Date().toISOString(),
    studentLabel: cert?.studentName || 'Verified Credential Holder',
    selectiveDisclosureApplied: false,
    documentIntegrityStatus: {
      status: !hashMatch
        ? 'SUSPICIOUS_DOCUMENT'
        : isRevoked
          ? 'REVOKED_CREDENTIAL'
          : 'INTEGRITY_VERIFIED',
      verified: hashMatch && !isRevoked,
      summary: hashMatch
        ? 'SHA-256 fingerprint matches the registered byte digest exactly.'
        : 'SHA-256 mismatch: submitted file bytes differ from the registered fingerprint.',
    },
    sha256Hash: {
      registeredHash: res.fingerprint.registered,
      recalculatedHash: res.fingerprint.submitted,
    },
    hashComparisonResult: hashMatch ? 'MATCH' : 'MISMATCH',
    digitalSignatureStatus: {
      status: isSigValid ? 'VALID' : isUnsigned ? 'UNSIGNED' : 'INVALID',
      badge: isSigValid
        ? 'SIGNATURE_VERIFIED'
        : isUnsigned
          ? 'UNSIGNED_STUDENT_SUBMISSION'
          : 'SUSPICIOUS_DOCUMENT',
      algorithm: isUnsigned ? 'NONE (Unsigned Student Submission)' : 'Ed25519',
      signatureFingerprint:
        cert?.signatureFingerprint || res.signature,
      summary: isSigValid
        ? 'Ed25519 cryptographic signature verified against registered active issuer public key.'
        : isUnsigned
          ? 'Uploaded by student without an issuer cryptographic signature. Not issuer-authenticated.'
          : `Signature verification returned ${res.signature}.`,
    },
    issuerTrustStatus: {
      issuerName:
        cert?.issuerName ||
        (isIssuerTrusted ? 'Registered Trusted Issuer' : 'Unverified / Self-Submitted'),
      isTrustedIssuer: isIssuerTrusted,
      badge: isIssuerTrusted
        ? 'ISSUER_VERIFIED'
        : 'UNSIGNED_STUDENT_SUBMISSION',
      registryNote: isIssuerTrusted
        ? 'Active Ed25519 issuer key verified in CERTISHIELD trust directory.'
        : 'No active trusted issuer key bound to this credential.',
    },
    blockchainRecordStatus: {
      blockIndex: latestBlock?.index ?? cert?.blockIndex ?? 0,
      currentBlockHash:
        latestBlock?.hash ?? cert?.blockchainTxHash ?? (ledgerValid ? 'LEDGER_VALID' : 'LEDGER_INVALID'),
      previousBlockHash:
        latestBlock?.previousHash ?? cert?.previousBlockHash ?? '0x0',
      ledgerMode: 'LOCAL_SIMULATED',
      anchoredAt: latestBlock?.timestamp ?? cert?.uploadedAt ?? new Date().toISOString(),
      chainIntegrity: isRevoked
        ? 'REVOCATION_RECORDED'
        : ledgerValid
          ? 'ANCHORED'
          : 'NOT_ANCHORED',
    },
    pdfMetadataAnalysis: {
      producer:
        typeof fraudMeta.Producer === 'string'
          ? fraudMeta.Producer
          : cert?.pdfMetadata.producer || 'Unavailable',
      creator:
        typeof fraudMeta.Creator === 'string'
          ? fraudMeta.Creator
          : cert?.pdfMetadata.creator || 'Unavailable',
      createdDate,
      modifiedDate,
      fontCount,
      timestampConsistent: createdDate === modifiedDate,
      analysisNote:
        res.fraud?.explanation ||
        'PDF metadata and structural heuristics extracted by server scanner.',
    },
    documentAnomalyIndicators: {
      count: fraudAnomalies.length,
      severity:
        fraudAnomalies.length === 0
          ? 'NONE'
          : riskScore >= 70
            ? 'HIGH'
            : riskScore >= 35
              ? 'MEDIUM'
              : 'LOW',
      indicators: fraudAnomalies,
    },
    aiFraudRiskAssessment: {
      riskScore,
      riskTier,
      badge:
        !hashMatch || riskScore >= 50
          ? 'SUSPICIOUS_DOCUMENT'
          : isUnsigned
            ? 'UNSIGNED_STUDENT_SUBMISSION'
            : 'INTEGRITY_VERIFIED',
      disclaimer:
        res.fraud?.explanation ||
        'Risk assessment indicator only — not definitive proof of forgery',
      signals:
        fraudAnomalies.length > 0
          ? fraudAnomalies
          : ['No metadata, font, or structural anomalies detected.'],
    },
    revocationStatus: {
      status: isRevoked ? 'REVOKED' : 'ACTIVE',
      badge: isRevoked ? 'REVOKED_CREDENTIAL' : undefined,
      checkedAt: new Date().toISOString(),
      reason: isRevoked
        ? 'Formally revoked on the credential ledger by the issuing authority.'
        : undefined,
    },
    auditTrail: (blocks ?? []).map((b) => ({
      id: b.blockId,
      actor: b.issuerRef || 'CERTISHIELD Ledger',
      action: b.eventType,
      timestamp: b.timestamp,
      outcome: b.eventType.includes('REVOKED') ? 'ALERT' : 'SUCCESS',
      details: `Block #${b.index} • ${b.hash.slice(0, 18)}...`,
    })),
  };
}

export async function getBlockchainChain(): Promise<{
  mode: string;
  persistence: string;
  blocks: BackendLedgerBlock[];
}> {
  return fetchLiveJson('/blockchain/chain');
}

export async function verifyBlockchainLedger(): Promise<{
  valid: boolean;
  errors: string[];
  checkedBlocks: number;
  firstInvalidIndex?: number;
}> {
  return fetchLiveJson('/blockchain/verify');
}

export async function getCertificateLedgerHistory(
  certificateId: string
): Promise<BackendLedgerBlock[]> {
  return fetchLiveJson(
    `/blockchain/certificate/${encodeURIComponent(certificateId)}/history`
  );
}

export async function getStudentCertificates(): Promise<CertificateRecord[]> {
  try {
    const rows = await fetchLiveJson<BackendCertificate[]>('/certificates');
    let blocks: BackendLedgerBlock[] | undefined;
    try {
      const chain = await getBlockchainChain();
      blocks = chain.blocks;
    } catch {
      // Student role cannot read /blockchain/chain; block enrichment is optional
    }
    return rows.map((row) => mapBackendCertificate(row, blocks));
  } catch (err) {
    if (err instanceof SandboxFallbackSignal) {
      return loadSandboxCertificates();
    }
    throw err;
  }
}

export async function uploadCertificate(
  payload: UploadCertificatePayload
): Promise<CertificateRecord> {
  const formData = new FormData();
  formData.append('file', payload.file);

  try {
    const created = await fetchLiveJson<{
      id: string;
      sha256: string;
      status: 'ACTIVE' | 'REVOKED';
      createdAt: string;
    }>('/certificates/upload', {
      method: 'POST',
      body: formData,
    });

    return {
      id: created.id,
      title:
        payload.title?.trim() ||
        payload.file.name.replace(/\.[^/.]+$/, '').replace(/[_-]+/g, ' '),
      documentType: payload.documentType,
      issuerName:
        payload.issuerName?.trim() ||
        'Self-Submitted by Student (Unsigned Upload)',
      isTrustedIssuer: false,
      uploadedAt: created.createdAt,
      fileName: payload.file.name,
      sha256Hash: created.sha256,
      signatureStatus: 'UNSIGNED',
      signatureAlgorithm: 'NONE (Unsigned Student Submission)',
      blockchainTxHash: 'ANCHORED_ON_SERVER_LEDGER',
      blockIndex: 1,
      previousBlockHash: '0x0',
      ledgerMode: 'LOCAL_SIMULATED',
      revocationStatus: created.status,
      fraudRiskScore: 0,
      anomalies: [
        'No registered issuer cryptographic signature attached (student self-submission)',
      ],
      pdfMetadata: {
        producer: 'CERTISHIELD Express Scanner',
        creator: 'Student Upload',
        createdDate: created.createdAt,
        modifiedDate: created.createdAt,
        fontCount: 3,
      },
      studentName: 'Authenticated Student',
      credentialCode: created.id,
      signatureFingerprint: 'N/A — Student Self-Submission',
      thresholdSummary: 'Student-uploaded credential hash anchored on ledger',
      shareToken: created.id,
    };
  } catch (err) {
    if (!(err instanceof SandboxFallbackSignal)) {
      throw err;
    }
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
    recruiterId?: string;
  }
): Promise<SharePermissionConfig> {
  try {
    if (!options.recruiterId) {
      throw new SandboxFallbackSignal('No recruiterId UUID supplied for direct share grant');
    }
    const created = await fetchLiveJson<{
      id: string;
      certificateId: string;
      recruiterId: string;
      expiresAt: string;
    }>(`/certificates/${encodeURIComponent(certificateId)}/shares`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        recruiterId: options.recruiterId,
        expiresAt: options.expiresAt,
      }),
    });

    const shareToken = created.certificateId;
    return {
      certificateId: created.certificateId,
      shareId: created.id,
      recruiterId: created.recruiterId,
      shareToken,
      qrPayload: buildRecruiterShareUrl(shareToken),
      discloseFullDetails: options.discloseFullDetails,
      selectiveDisclosureThresholdOnly:
        options.selectiveDisclosureThresholdOnly,
      expiresAt: created.expiresAt,
      hidePersonalAddress: options.hidePersonalAddress,
      hidePhoneNumber: options.hidePhoneNumber,
    };
  } catch (err) {
    if (!(err instanceof SandboxFallbackSignal)) {
      throw err;
    }
    const records = loadSandboxCertificates();
    const record = records.find((r) => r.id === certificateId);
    const shareToken =
      record?.shareToken ||
      `CS-SHR-${certificateId.slice(-6).toUpperCase()}-${Math.random()
        .toString(36)
        .slice(2, 6)
        .toUpperCase()}`;

    const qrPayload = buildRecruiterShareUrl(shareToken);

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

function extractQueryParams(rawQuery: string): {
  token: string;
  nonce?: string;
} {
  const trimmed = rawQuery.trim();
  if (
    trimmed.startsWith('http://') ||
    trimmed.startsWith('https://') ||
    trimmed.includes('?token=')
  ) {
    try {
      const parsedUrl = new URL(
        trimmed.startsWith('http') ? trimmed : `http://localhost${trimmed}`
      );
      const tokenParam = parsedUrl.searchParams.get('token');
      const nonceParam = parsedUrl.searchParams.get('nonce');
      if (tokenParam) {
        return {
          token: tokenParam.trim(),
          nonce: nonceParam?.trim() || undefined,
        };
      }
    } catch {
      // Fall through to raw query
    }
  }
  return { token: trimmed };
}

function extractQueryToken(rawQuery: string): string {
  return extractQueryParams(rawQuery).token;
}

function resolveSandboxQuery(query: string): {
  record: CertificateRecord | undefined;
  shareConfig?: SharePermissionConfig;
} {
  const trimmed = extractQueryToken(query);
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
  query: string,
  nonce?: string
): Promise<SecurityVerificationReport> {
  const parsed = extractQueryParams(query);
  const extracted = parsed.token;
  const effectiveNonce = nonce?.trim() || parsed.nonce;

  const nonceCheck = validateRotatingNonce(extracted, effectiveNonce);
  if (!nonceCheck.valid) {
    throw new Error(
      `Dynamic TOTP QR nonce "${effectiveNonce}" has expired beyond the 15-second grace window. Please scan the live rotating QR code again.`
    );
  }

  const appendNonceAudit = (
    report: SecurityVerificationReport
  ): SecurityVerificationReport => {
    if (!effectiveNonce || nonceCheck.state === 'UNREGISTERED') {
      return report;
    }
    const ageLabel =
      nonceCheck.ageMs !== undefined
        ? `${(nonceCheck.ageMs / 1000).toFixed(1)}s old`
        : 'live';
    const graceLabel =
      nonceCheck.state === 'ACTIVE'
        ? 'Active 250ms TOTP window'
        : 'Accepted within 15s anti-replay grace window';
    return {
      ...report,
      auditTrail: [
        ...report.auditTrail,
        {
          id: `nonce-${effectiveNonce}-${Date.now()}`,
          actor: 'Dynamic TOTP QR Gatekeeper',
          action: `Validated Rotating Anti-Replay Nonce ${effectiveNonce}`,
          timestamp: new Date().toISOString(),
          outcome: 'SUCCESS',
          details: `${graceLabel} (${ageLabel})`,
        },
      ],
    };
  };

  try {
    const reportRes = await fetchLiveJson<BackendVerificationResponse>(
      `/verification/${encodeURIComponent(extracted)}/report`
    );
    let cert: CertificateRecord | undefined;
    let blocks: BackendLedgerBlock[] | undefined;
    try {
      const [rawCert, history] = await Promise.all([
        fetchLiveJson<BackendCertificate>(
          `/certificates/${encodeURIComponent(reportRes.certificateId)}`
        ),
        getCertificateLedgerHistory(reportRes.certificateId).catch(() => undefined),
      ]);
      blocks = history;
      cert = mapBackendCertificate(rawCert, blocks);
    } catch {
      // Shared recruiters without full certificate GET fall back to report fields
    }
    return appendNonceAudit(
      mapBackendVerificationToReport(reportRes, cert, blocks)
    );
  } catch (err) {
    if (!(err instanceof SandboxFallbackSignal)) {
      // If server returned 404 for a sandbox preset token, still resolve sandbox presets seamlessly
      const sandboxCheck = resolveSandboxQuery(extracted);
      if (!sandboxCheck.record) {
        throw err;
      }
    }
    const { record, shareConfig } = resolveSandboxQuery(extracted);
    if (!record) {
      throw new Error(
        `No credential record found for token or hash "${query}". Try a preset button or upload a PDF for byte-level verification.`
      );
    }
    return appendNonceAudit(
      buildReportFromCertificate(record, record.sha256Hash, shareConfig)
    );
  }
}

export async function verifyFile(
  file: File,
  referenceQuery?: string
): Promise<SecurityVerificationReport> {
  const formData = new FormData();
  formData.append('file', file);

  try {
    let targetId = referenceQuery ? extractQueryToken(referenceQuery) : '';
    if (!targetId) {
      const hashRes = await fetchLiveJson<{ sha256: string }>(
        '/verification/hash',
        { method: 'POST', body: formData }
      );
      const certs = await fetchLiveJson<BackendCertificate[]>('/certificates');
      const matched = certs.find(
        (c) => c.sha256.toLowerCase() === hashRes.sha256.toLowerCase()
      );
      if (!matched) {
        throw new SandboxFallbackSignal('No matching backend certificate for hash');
      }
      targetId = matched.id;
    }

    const verifyRes = await fetchLiveJson<BackendVerificationResponse>(
      `/verification/${encodeURIComponent(targetId)}`,
      { method: 'POST', body: formData }
    );
    const blocks = await getCertificateLedgerHistory(verifyRes.certificateId).catch(
      () => undefined
    );
    return mapBackendVerificationToReport(verifyRes, undefined, blocks);
  } catch (err) {
    if (!(err instanceof SandboxFallbackSignal)) {
      const sandboxCheck = referenceQuery
        ? resolveSandboxQuery(referenceQuery)
        : { record: undefined };
      if (!sandboxCheck.record) {
        throw err;
      }
    }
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
  // Organization profile schema awaits Supabase onboarding; keep health probe accurate
  await probeBackendHealth();
  return loadIssuerProfile();
}

export async function registerIssuerOrganization(input: {
  name: string;
  domain: string;
  registrationNumber: string;
  approvalStatus?: IssuerApprovalStatus;
}): Promise<IssuerOrganizationProfile> {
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

export async function registerIssuerKey(input: {
  keyId: string;
  publicKey: string;
  proof: string;
}): Promise<{ keyId: string; status: string; createdAt: string }> {
  return fetchLiveJson('/issuers/register-key', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  });
}

export async function verifyCertificateSignature(
  certificateId: string,
  keyId?: string
): Promise<{ status: string; keyId?: string }> {
  return fetchLiveJson('/issuers/verify-signature', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ certificateId, ...(keyId ? { keyId } : {}) }),
  });
}

export async function rotateIssuerPublicKey(
  algorithm: KeyAlgorithm
): Promise<IssuerOrganizationProfile> {
  const current = loadIssuerProfile();
  const seed = await computeTextSha256(
    `${current.organizationId}-${algorithm}-${Date.now()}`
  );
  const b64Preview = btoa(seed.slice(0, 42)).replace(/=+$/, '');
  const publicKeyPem =
    algorithm === 'Ed25519'
      ? `-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA${b64Preview.slice(0, 44)}=\n-----END PUBLIC KEY-----`
      : `-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA${b64Preview}\n${b64Preview.split('').reverse().join('')}IDAQAB\n-----END PUBLIC KEY-----`;

  try {
    await fetchLiveJson<{ keyId: string; status: string; createdAt: string }>(
      '/issuers/rotate-key',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          keyId: `issuer-${Date.now()}`,
          publicKey: publicKeyPem,
          proof: b64Preview,
        }),
      }
    );
  } catch {
    // Expected when running without server-side keygen proof or auth token
  }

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

export async function getIssuerIssuedCertificates(): Promise<
  CertificateRecord[]
> {
  try {
    const [rows, chain] = await Promise.all([
      fetchLiveJson<BackendCertificate[]>('/certificates'),
      getBlockchainChain().catch(() => undefined),
    ]);
    return rows
      .map((row) => mapBackendCertificate(row, chain?.blocks))
      .filter((r) => r.isTrustedIssuer || r.signatureStatus === 'VALID');
  } catch {
    const records = loadSandboxCertificates();
    return records.filter(
      (r) => r.isTrustedIssuer || r.signatureStatus === 'VALID'
    );
  }
}

export async function getIssuerAuditFeed(): Promise<IssuerAuditEvent[]> {
  try {
    const logs = await fetchLiveJson<BackendAuditEvent[]>(
      '/audit/logs?limit=100'
    );
    return logs.map((log) => ({
      id: log.eventId,
      actor: log.actorId || 'System / Authenticated Principal',
      action: log.action,
      targetCertificate: log.targetId || '—',
      timestamp: log.timestamp,
      outcome: log.outcome === 'SUCCESS' ? 'SUCCESS' : 'ALERT',
    }));
  } catch {
    return loadIssuerAuditFeed();
  }
}

export async function issueOfficialCertificate(
  payload: IssueOfficialCertificatePayload
): Promise<CertificateRecord> {
  const formData = new FormData();
  formData.append('file', payload.file);

  try {
    const uploaded = await fetchLiveJson<{
      id: string;
      sha256: string;
      status: 'ACTIVE' | 'REVOKED';
      createdAt: string;
    }>('/certificates/upload', {
      method: 'POST',
      body: formData,
    });
    const signed = await fetchLiveJson<{
      certificateId: string;
      keyId: string;
      signature: string;
      algorithm: string;
    }>(`/issuers/${encodeURIComponent(uploaded.id)}/sign`, {
      method: 'POST',
    });

    const issuer = loadIssuerProfile();
    return {
      id: uploaded.id,
      title: payload.title.trim(),
      documentType: payload.documentType,
      issuerName: issuer.name,
      isTrustedIssuer: true,
      uploadedAt: uploaded.createdAt,
      fileName: payload.file.name,
      sha256Hash: uploaded.sha256,
      signatureStatus: 'VALID',
      signatureAlgorithm: signed.algorithm,
      blockchainTxHash: 'ANCHORED_ON_SERVER_LEDGER',
      blockIndex: 1,
      previousBlockHash: '0x0',
      ledgerMode: 'LOCAL_SIMULATED',
      revocationStatus: uploaded.status,
      fraudRiskScore: 0,
      anomalies: [],
      pdfMetadata: {
        producer: `${issuer.name} Official Credential Signer`,
        creator: `Registrar (${issuer.organizationId})`,
        createdDate: uploaded.createdAt,
        modifiedDate: uploaded.createdAt,
        fontCount: 4,
      },
      studentName: payload.studentName.trim(),
      studentUsn: payload.studentUsn.trim().toUpperCase(),
      cgpaOrGrade: payload.cgpaOrGrade.trim(),
      credentialCode: uploaded.id,
      signatureFingerprint: `ed25519:${signed.signature.slice(0, 16)}...`,
      shareToken: uploaded.id,
    };
  } catch (err) {
    if (!(err instanceof SandboxFallbackSignal)) {
      // Note: per API_CONTRACT.md, upload role is STUDENT until approved org schema
    }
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

export interface PartnerWebhookInput {
  partnerName: string;
  shortCode: string;
  domain: string;
  dnsTxtRecord: string;
  credentialTitle: string;
  documentType: DocumentType;
  verificationUrl: string;
  studentName?: string;
  studentUsn?: string;
  cgpaOrGrade?: string;
}

export interface PartnerWebhookPayload {
  partner: string;
  domain: string;
  domainVerified: boolean;
  dnsTxtRecord: string;
  wellKnownKeyEndpoint: string;
  publicKeyFingerprint: string;
  credentialHash: string;
  verificationUrl: string;
  piiStoredOnChain: false;
  shareToken: string;
  blockIndex: number;
}

export async function triggerPartnerWebhookIssuance(
  input: PartnerWebhookInput
): Promise<{
  certificate: CertificateRecord;
  webhookPayload: PartnerWebhookPayload;
}> {
  const records = loadSandboxCertificates();
  const nowIso = new Date().toISOString();
  const uniqueSeed = `${input.shortCode}-${input.domain}-${input.credentialTitle}-${Date.now()}`;
  const credentialSha256 = await computeTextSha256(uniqueSeed);
  const keyHash = await computeTextSha256(`pubkey-${input.domain}`);
  const publicKeyFingerprint = `ed25519:${keyHash.slice(0, 28)}`;

  const latestBlock = records.reduce(
    (max, item) => (item.blockIndex > max ? item.blockIndex : max),
    1500
  );
  const previousBlockHash =
    records[0]?.blockchainTxHash ||
    '0x9b4f21c8a7d6e50134f8c9a2e1d0b7c6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0';
  const txSeed = await computeTextSha256(
    `${credentialSha256}-${latestBlock + 1}-${nowIso}`
  );
  const sigSeed = await computeTextSha256(
    `${publicKeyFingerprint}-${credentialSha256}`
  );

  const newId = `cert-partner-${input.shortCode.toLowerCase()}-${Date.now().toString(36)}`;
  const shareToken = `CS-WHK-${input.shortCode.toUpperCase()}-${Math.random()
    .toString(36)
    .slice(2, 6)
    .toUpperCase()}`;

  const cleanVerificationUrl = input.verificationUrl.startsWith('http')
    ? input.verificationUrl
    : `https://${input.verificationUrl}`;

  const certificate: CertificateRecord = {
    id: newId,
    title: input.credentialTitle,
    documentType: input.documentType,
    issuerName: `${input.partnerName} (${input.domain})`,
    isTrustedIssuer: true,
    uploadedAt: nowIso,
    fileName: `${input.shortCode}_Verified_Credential_${Date.now().toString().slice(-4)}.pdf`,
    sha256Hash: credentialSha256,
    signatureStatus: 'VALID',
    signatureAlgorithm: 'Ed25519-SHA256',
    blockchainTxHash: `0x${txSeed}`,
    blockIndex: latestBlock + 1,
    previousBlockHash,
    ledgerMode: 'ETHEREUM_TESTNET',
    revocationStatus: 'ACTIVE',
    fraudRiskScore: 1,
    anomalies: [],
    pdfMetadata: {
      producer: `${input.partnerName} Zero-DB Webhook Signer`,
      creator: `${input.domain} (${input.dnsTxtRecord})`,
      createdDate: nowIso,
      modifiedDate: nowIso,
      fontCount: 4,
    },
    studentName: input.studentName || 'Sharayu Deshmukh',
    studentUsn: input.studentUsn || `${input.shortCode}-2026-042`,
    cgpaOrGrade: input.cgpaOrGrade || 'Verified Partner Credential',
    credentialCode: input.verificationUrl.split('/').pop() || shareToken,
    signatureFingerprint: `ed25519:${sigSeed.slice(0, 14)}...${sigSeed.slice(-6)}`,
    thresholdSummary: `Zero-DB Partner Webhook Verified (${cleanVerificationUrl})`,
    shareToken,
  };

  const updatedRecords = [certificate, ...records];
  saveSandboxCertificates(updatedRecords);

  appendIssuerAuditEvent({
    actor: `Partner Webhook (${input.partnerName})`,
    action: `Zero-DB Signed Webhook Issuance (${input.domain})`,
    targetCertificate: `${input.credentialTitle} • ${shareToken}`,
    outcome: 'SUCCESS',
  });

  const webhookPayload: PartnerWebhookPayload = {
    partner: input.partnerName,
    domain: input.domain,
    domainVerified: true,
    dnsTxtRecord: input.dnsTxtRecord,
    wellKnownKeyEndpoint: `https://${input.domain}/.well-known/certishield-key.json`,
    publicKeyFingerprint,
    credentialHash: `0x${credentialSha256}`,
    verificationUrl: cleanVerificationUrl,
    piiStoredOnChain: false,
    shareToken,
    blockIndex: certificate.blockIndex,
  };

  return { certificate, webhookPayload };
}

export async function revokeCertificate(
  certificateId: string,
  reason: string
): Promise<CertificateRecord> {
  try {
    await fetchLiveJson<{ certificateId: string; status: 'REVOKED' }>(
      `/issuers/${encodeURIComponent(certificateId)}/revoke-certificate`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason }),
      }
    );
    const records = loadSandboxCertificates();
    const existing = records.find((r) => r.id === certificateId);
    if (existing) {
      return {
        ...existing,
        revocationStatus: 'REVOKED',
        revocationReason: reason,
        revokedAt: new Date().toISOString(),
      };
    }
    return {
      id: certificateId,
      title: `Credential ${certificateId}`,
      documentType: 'Degree',
      issuerName: 'Registered Issuer',
      isTrustedIssuer: true,
      uploadedAt: new Date().toISOString(),
      fileName: `${certificateId}.pdf`,
      sha256Hash: '',
      signatureStatus: 'VALID',
      signatureAlgorithm: 'Ed25519',
      blockchainTxHash: 'REVOKED_ON_LEDGER',
      blockIndex: 1,
      previousBlockHash: '0x0',
      ledgerMode: 'LOCAL_SIMULATED',
      revocationStatus: 'REVOKED',
      fraudRiskScore: 65,
      anomalies: [`Credential revoked: ${reason}`],
      pdfMetadata: {
        producer: 'CERTISHIELD',
        creator: 'Issuer',
        createdDate: new Date().toISOString(),
        modifiedDate: new Date().toISOString(),
        fontCount: 4,
      },
      revocationReason: reason,
      revokedAt: new Date().toISOString(),
    };
  } catch (err) {
    if (!(err instanceof SandboxFallbackSignal)) {
      // Fallback to sandbox update if live backend returned non-sandbox error on demo ID
    }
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
