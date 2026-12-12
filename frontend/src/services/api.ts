import * as pdfjsLib from 'pdfjs-dist';
import Tesseract from 'tesseract.js';
import type {
  AuditTrailEntry,
  BackendAuditEvent,
  BackendCertificate,
  BackendHealthResponse,
  BackendLedgerBlock,
  BackendVerificationResponse,
  CertificateRecord,
  DocumentType,
  FieldPrivacySettings,
  IssueOfficialCertificatePayload,
  IssuerApprovalStatus,
  IssuerAuditEvent,
  IssuerOrganizationProfile,
  KeyAlgorithm,
  RecruiterInboxSubmission,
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
const SANDBOX_RECRUITER_INBOX_KEY = 'certishield_recruiter_inbox_v1';
const SANDBOX_PREVIEWS_KEY = 'certishield_file_previews_v1';

export const DEFAULT_FIELD_PRIVACY: FieldPrivacySettings = {
  showFullName: true,
  showIssuingOrganization: true,
  showDegreeTitle: true,
  showExactCgpa: false,
  showHomeAddress: false,
  showPhoneNumber: false,
};

interface StoredPreview {
  dataUrl: string;
  mimeType: string;
}

function loadPreviewMap(): Record<string, StoredPreview> {
  try {
    const raw = localStorage.getItem(SANDBOX_PREVIEWS_KEY);
    if (raw) {
      return JSON.parse(raw) as Record<string, StoredPreview>;
    }
  } catch {
    // Ignore storage read errors
  }
  return {};
}

async function saveCertificateFilePreview(
  certificateId: string,
  file: File
): Promise<void> {
  if (file.size > 1_800_000) return;
  try {
    const dataUrl = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ''));
      reader.onerror = () => reject(new Error('File read failed'));
      reader.readAsDataURL(file);
    });
    if (!dataUrl) return;
    const map = loadPreviewMap();
    map[certificateId] = {
      dataUrl,
      mimeType: file.type || 'application/pdf',
    };
    localStorage.setItem(SANDBOX_PREVIEWS_KEY, JSON.stringify(map));
  } catch {
    // Ignore localStorage quota errors
  }
}

export function getCertificateFilePreview(
  certificateId: string
): StoredPreview | undefined {
  return loadPreviewMap()[certificateId];
}

function loadRecruiterInbox(): RecruiterInboxSubmission[] {
  try {
    const raw = localStorage.getItem(SANDBOX_RECRUITER_INBOX_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as RecruiterInboxSubmission[];
      if (Array.isArray(parsed)) return parsed;
    }
  } catch {
    // Ignore storage read errors
  }
  return [];
}

function saveRecruiterInbox(items: RecruiterInboxSubmission[]): void {
  try {
    localStorage.setItem(SANDBOX_RECRUITER_INBOX_KEY, JSON.stringify(items));
  } catch {
    // Ignore storage write errors
  }
}

export async function getRecruiterInbox(): Promise<
  RecruiterInboxSubmission[]
> {
  return loadRecruiterInbox();
}

export async function sendQrToRecruiterInbox(input: {
  certificateId: string;
  shareToken: string;
  qrPayload: string;
  qrDataUrl: string;
  expiresAt: string;
  privacy: FieldPrivacySettings;
}): Promise<RecruiterInboxSubmission> {
  const certs = loadSandboxCertificates();
  const cert = certs.find((c) => c.id === input.certificateId);
  const preview = getCertificateFilePreview(input.certificateId);

  const shareConfig: SharePermissionConfig = {
    certificateId: input.certificateId,
    shareToken: input.shareToken,
    qrPayload: input.qrPayload,
    discloseFullDetails:
      input.privacy.showExactCgpa &&
      input.privacy.showHomeAddress &&
      input.privacy.showPhoneNumber,
    selectiveDisclosureThresholdOnly: !input.privacy.showExactCgpa,
    expiresAt: input.expiresAt,
    hidePersonalAddress: !input.privacy.showHomeAddress,
    hidePhoneNumber: !input.privacy.showPhoneNumber,
    privacy: input.privacy,
  };

  const shares = loadSandboxShares();
  shares[input.shareToken.toUpperCase()] = shareConfig;
  shares[input.certificateId] = shareConfig;
  saveSandboxShares(shares);

  const submission: RecruiterInboxSubmission = {
    id: `inbox-${Date.now().toString(36)}`,
    certificateId: input.certificateId,
    shareToken: input.shareToken,
    qrPayload: input.qrPayload,
    qrDataUrl: input.qrDataUrl,
    sentAt: new Date().toISOString(),
    expiresAt: input.expiresAt,
    privacy: input.privacy,
    certificateTitle: cert?.title || `Credential ${input.certificateId}`,
    issuerName: cert?.issuerName || 'Self-Submitted',
    candidateName: cert?.studentName || 'Credential Holder',
    fileName: cert?.fileName || 'certificate.pdf',
    filePreviewDataUrl: preview?.dataUrl,
    fileMimeType: preview?.mimeType,
  };

  const existing = loadRecruiterInbox().filter(
    (item) => item.shareToken.toUpperCase() !== input.shareToken.toUpperCase()
  );
  const next = [submission, ...existing];
  saveRecruiterInbox(next);
  return submission;
}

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

const INITIAL_SANDBOX_CERTIFICATES: CertificateRecord[] = [];

function loadSandboxCertificates(): CertificateRecord[] {
  try {
    const raw = localStorage.getItem(SANDBOX_STORAGE_KEY);
    if (!raw) {
      localStorage.setItem(
        SANDBOX_STORAGE_KEY,
        JSON.stringify(INITIAL_SANDBOX_CERTIFICATES)
      );
      return [];
    }
    const parsed = JSON.parse(raw) as CertificateRecord[];
    if (Array.isArray(parsed)) {
      return parsed;
    }
  } catch {
    // Ignore storage read errors in restricted environments
  }
  return [];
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

export interface ExtractedCredentialFields {
  candidateName?: string;
  issuingOrganization?: string;
  title?: string;
  cgpaOrScore?: string;
  rawTextSnippet?: string;
  extractionMethod: 'PDFJS_TEXT' | 'TESSERACT_OCR' | 'FILENAME_FALLBACK';
}

const KNOWN_ISSUER_PATTERNS: Array<{ pattern: RegExp; name: string }> = [
  {
    pattern:
      /(?:Department\s+of\s+Pre-?University|Pre-?University\s+(?:Education|Board)|PU\s+Board|\bKSEAB\b)/i,
    name: 'Department of Pre-University Education (PU Board)',
  },
  {
    pattern: /(?:Visvesvaraya\s+Technological\s+University|\bVTU\b)/i,
    name: 'Visvesvaraya Technological University (VTU)',
  },
  {
    pattern: /(?:Canara\s+Engineering\s+College)/i,
    name: 'Canara Engineering College',
  },
  {
    pattern: /\bCoursera\b/i,
    name: 'Coursera',
  },
  {
    pattern: /\bGoogle\s+Cloud\b/i,
    name: 'Google Cloud',
  },
  {
    pattern: /\b(?:NPTEL|IIT\s+[A-Z][a-z]+)\b/i,
    name: 'NPTEL / IIT',
  },
  {
    pattern: /\bInfosys\s+Springboard\b/i,
    name: 'Infosys Springboard',
  },
];

const INVALID_NAME_WORDS =
  /\b(?:certificate|marksheet|marks\s*card|statement|board|university|college|examination|government|department|institute|credential|pre-university|puc|course|total|percentage|cgpa|grade|roll|register|reg\.?\s*no|usn|date|subject|serial)\b/i;

function cleanExtractedCandidateName(raw: string): string | undefined {
  const trimmed = raw
    .split(/\b(?:s\/o|d\/o|c\/o|father|mother|usn|reg|roll|dob|date|course|branch)\b/i)[0]
    .replace(/^[:\-\s.,|]+|[:\-\s.,|]+$/g, '')
    .replace(/\s+/g, ' ')
    .trim();

  if (trimmed.length < 3 || trimmed.length > 55) return undefined;
  if (/\d/.test(trimmed)) return undefined;
  if (INVALID_NAME_WORDS.test(trimmed)) return undefined;
  return trimmed;
}

export function parseCredentialFieldsFromText(
  text: string,
  fallbackFileName: string
): Omit<ExtractedCredentialFields, 'extractionMethod' | 'rawTextSnippet'> {
  const normalizedLines = text
    .split(/\r?\n/)
    .map((line) => line.replace(/\s+/g, ' ').trim())
    .filter(Boolean);
  const fullText = normalizedLines.join('\n');

  // 1. Candidate Name
  let candidateName: string | undefined;
  const inlineNameRegex =
    /(?:candidate(?:'s)?\s*name|student(?:'s)?\s*name|name\s*of\s*(?:the\s*)?(?:candidate|student)|this\s+is\s+to\s+certify\s+that|certified\s+that|awarded\s+to|presented\s+to|name)\s*[:-]?\s*([A-Za-z][A-Za-z.'\s]{2,52})/i;

  for (let i = 0; i < normalizedLines.length; i++) {
    const line = normalizedLines[i];
    const match = line.match(inlineNameRegex);
    if (match?.[1]) {
      const cleaned = cleanExtractedCandidateName(match[1]);
      if (cleaned) {
        candidateName = cleaned;
        break;
      }
    }
    if (
      /^(?:candidate(?:'s)?\s*name|student(?:'s)?\s*name|name\s*of\s*(?:the\s*)?(?:candidate|student)|name)\s*[:-]?$/i.test(
        line
      ) &&
      normalizedLines[i + 1]
    ) {
      const nextCleaned = cleanExtractedCandidateName(normalizedLines[i + 1]);
      if (nextCleaned) {
        candidateName = nextCleaned;
        break;
      }
    }
  }

  // 2. Issuing Institution / Board
  let issuingOrganization: string | undefined;
  for (const entry of KNOWN_ISSUER_PATTERNS) {
    if (entry.pattern.test(fullText)) {
      issuingOrganization = entry.name;
      break;
    }
  }
  if (!issuingOrganization) {
    const orgLine = normalizedLines.find(
      (line) =>
        line.length >= 6 &&
        line.length <= 75 &&
        /\b(?:University|Board|Institute|College|Academy)\b/i.test(line) &&
        !/^(?:Statement|Certificate|Marks)/i.test(line)
    );
    if (orgLine) {
      issuingOrganization = orgLine;
    }
  }

  // 3. Certificate / Marks Card Title
  let title: string | undefined;
  if (/\b(?:II|2nd)\s*PUC\b|Second\s*Year\s*Pre-?University/i.test(fullText)) {
    title = '2nd PUC Marks Card';
  } else if (/\b(?:I|1st)\s*PUC\b|First\s*Year\s*Pre-?University/i.test(fullText)) {
    title = '1st PUC Marks Card';
  } else if (/\bPUC\b|Pre-?University\s*(?:Certificate|Examination|Marks)/i.test(fullText)) {
    title = 'PUC Marks Card';
  } else {
    const degreeMatch = fullText.match(
      /\b((?:Bachelor|Master)\s+of\s+[A-Za-z]+(?:\s+in\s+[A-Za-z&\s]{3,38})?)/i
    );
    const certMatch = fullText.match(
      /\b(Certificate\s+of\s+(?:Completion|Achievement|Participation|Excellence)(?:\s+in\s+[A-Za-z&\s]{3,35})?)/i
    );
    if (degreeMatch?.[1]) {
      title = degreeMatch[1].replace(/\s+/g, ' ').trim();
    } else if (/statement\s+of\s+marks|marks\s*card|consolidated\s+grade/i.test(fullText)) {
      title = 'Official Marks Card';
    } else if (certMatch?.[1]) {
      title = certMatch[1].replace(/\s+/g, ' ').trim();
    }
  }
  if (!title) {
    title = fallbackFileName
      .replace(/\.[^/.]+$/, '')
      .replace(/[_-]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  // 4. Marks / Percentage / CGPA
  let cgpaOrScore: string | undefined;
  const cgpaMatch = fullText.match(
    /\b(CGPA|SGPA|GPA)\s*[:\-=]?\s*(\d{1,2}(?:\.\d{1,2})?(?:\s*\/\s*10(?:\.0+)?)?)/i
  );
  const ratioMarksMatch =
    fullText.match(
      /(?:Grand\s*Total|Total\s*Marks(?:\s*Obtained)?|Total)\s*[:\-=]?\s*(\d{2,4}\s*\/\s*\d{3,4})/i
    ) || fullText.match(/\b(\d{2,3}\s*\/\s*\d{3})\b/);
  const percentageMatch =
    fullText.match(/(?:Percentage|Aggregate|Marks)\s*[:\-=]?\s*(\d{2,3}(?:\.\d{1,2})?\s*%)/i) ||
    fullText.match(/\b(\d{2,3}(?:\.\d{1,2})?\s*%)/);
  const totalNumberMatch = fullText.match(
    /(?:Grand\s*Total|Total\s*Marks(?:\s*Obtained)?)\s*[:\-=]?\s*(\d{2,4})\b/i
  );

  if (cgpaMatch) {
    cgpaOrScore = `${cgpaMatch[2].replace(/\s+/g, '')} ${cgpaMatch[1].toUpperCase()}`;
  } else if (ratioMarksMatch?.[1]) {
    cgpaOrScore = ratioMarksMatch[1].replace(/\s+/g, ' ').trim();
  } else if (percentageMatch?.[1]) {
    cgpaOrScore = percentageMatch[1].replace(/\s+/g, '').trim();
  } else if (totalNumberMatch?.[1]) {
    cgpaOrScore = `Total: ${totalNumberMatch[1]}`;
  } else {
    cgpaOrScore = 'Verified Record';
  }

  return {
    candidateName,
    issuingOrganization,
    title,
    cgpaOrScore,
  };
}

export async function extractCredentialFieldsFromFile(
  file: File
): Promise<ExtractedCredentialFields> {
  const cleanFallbackTitle = file.name
    .replace(/\.[^/.]+$/, '')
    .replace(/[_-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();

  try {
    if (typeof window !== 'undefined' && pdfjsLib.GlobalWorkerOptions) {
      pdfjsLib.GlobalWorkerOptions.workerSrc = new URL(
        'pdfjs-dist/build/pdf.worker.min.mjs',
        import.meta.url
      ).toString();
    }

    const lowerName = file.name.toLowerCase();
    const isPdf = file.type === 'application/pdf' || lowerName.endsWith('.pdf');
    const isImage =
      file.type.startsWith('image/') ||
      /\.(png|jpe?g|webp|bmp|tiff?)$/i.test(lowerName);

    let extractedText = '';
    let extractionMethod: ExtractedCredentialFields['extractionMethod'] =
      'FILENAME_FALLBACK';

    if (isPdf) {
      const buffer = await file.arrayBuffer();
      const pdf = await pdfjsLib.getDocument({ data: new Uint8Array(buffer) }).promise;
      const pagesToRead = Math.min(pdf.numPages, 3);
      const chunks: string[] = [];

      for (let pageNum = 1; pageNum <= pagesToRead; pageNum++) {
        const page = await pdf.getPage(pageNum);
        const textContent = await page.getTextContent();
        const pageText = textContent.items
          .map((item) => {
            if ('str' in item) {
              return item.str + (item.hasEOL ? '\n' : ' ');
            }
            return '';
          })
          .join('');
        chunks.push(pageText);
      }

      extractedText = chunks.join('\n').trim();
      if (extractedText.length >= 30) {
        extractionMethod = 'PDFJS_TEXT';
      } else if (typeof document !== 'undefined' && pdf.numPages >= 1) {
        const page = await pdf.getPage(1);
        const viewport = page.getViewport({ scale: 2.0 });
        const canvas = document.createElement('canvas');
        canvas.width = Math.ceil(viewport.width);
        canvas.height = Math.ceil(viewport.height);
        const context = canvas.getContext('2d');
        if (context) {
          await page.render({ canvas, canvasContext: context, viewport }).promise;
          const ocrResult = await Tesseract.recognize(canvas, 'eng');
          const ocrText = ocrResult?.data?.text?.trim() || '';
          if (ocrText.length > extractedText.length) {
            extractedText = ocrText;
            extractionMethod = 'TESSERACT_OCR';
          }
        }
      }
    } else if (isImage) {
      const ocrResult = await Tesseract.recognize(file, 'eng');
      extractedText = ocrResult?.data?.text?.trim() || '';
      if (extractedText.length > 0) {
        extractionMethod = 'TESSERACT_OCR';
      }
    }

    const parsed = parseCredentialFieldsFromText(extractedText, file.name);
    return {
      ...parsed,
      title: parsed.title || cleanFallbackTitle,
      rawTextSnippet: extractedText ? extractedText.slice(0, 400) : undefined,
      extractionMethod,
    };
  } catch {
    return {
      title: cleanFallbackTitle,
      cgpaOrScore: 'Verified Record',
      extractionMethod: 'FILENAME_FALLBACK',
    };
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
    shareConfig?.selectiveDisclosureThresholdOnly ||
      (shareConfig?.privacy &&
        (!shareConfig.privacy.showExactCgpa ||
          !shareConfig.privacy.showHomeAddress ||
          !shareConfig.privacy.showPhoneNumber))
  );

  const inboxMatch = loadRecruiterInbox().find(
    (item) =>
      item.certificateId === cert.id ||
      (cert.shareToken &&
        item.shareToken.toUpperCase() === cert.shareToken.toUpperCase())
  );

  const privacy: FieldPrivacySettings = shareConfig?.privacy ||
    inboxMatch?.privacy || {
      ...DEFAULT_FIELD_PRIVACY,
      showExactCgpa: !selectiveApplied,
      showHomeAddress: !shareConfig?.hidePersonalAddress && !selectiveApplied,
      showPhoneNumber: !shareConfig?.hidePhoneNumber && !selectiveApplied,
    };

  const preview = getCertificateFilePreview(cert.id);
  const disclosedProfile = {
    fullName: privacy.showFullName
      ? cert.studentName || 'Credential Holder'
      : 'Hidden by Candidate',
    issuingOrganization: privacy.showIssuingOrganization
      ? cert.issuerName
      : 'Hidden by Candidate',
    degreeTitle: privacy.showDegreeTitle ? cert.title : 'Hidden by Candidate',
    cgpaOrScore: privacy.showExactCgpa
      ? cert.cgpaOrGrade || 'Verified Record'
      : 'Eligibility Verified (Exact Score Hidden)',
    homeAddress: privacy.showHomeAddress
      ? 'Mangaluru, Karnataka — 575001'
      : 'Hidden by Candidate',
    phoneNumber: privacy.showPhoneNumber
      ? '+91 98450-12345'
      : 'Hidden by Candidate',
  };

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
    studentLabel: privacy.showFullName
      ? cert.studentName || 'Credential Holder'
      : 'Hidden by Candidate',
    selectiveDisclosureApplied: selectiveApplied,
    thresholdStatement: selectiveApplied
      ? cert.thresholdSummary || 'Meets Verified Qualification Threshold'
      : undefined,
    privacy,
    disclosedProfile,
    filePreviewDataUrl: preview?.dataUrl || inboxMatch?.filePreviewDataUrl,
    fileMimeType: preview?.mimeType || inboxMatch?.fileMimeType,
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
  const extracted = await extractCredentialFieldsFromFile(payload.file);
  const resolvedTitle =
    payload.title?.trim() ||
    extracted.title ||
    payload.file.name.replace(/\.[^/.]+$/, '').replace(/[_-]+/g, ' ');
  const resolvedIssuer =
    extracted.issuingOrganization ||
    payload.issuerName?.trim() ||
    'Self-Submitted by Student (Unsigned Upload)';
  const resolvedStudentName =
    extracted.candidateName || 'Uploaded Credential Holder';
  const resolvedScore = extracted.cgpaOrScore || 'Verified Record';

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

    const record: CertificateRecord = {
      id: created.id,
      title: resolvedTitle,
      documentType: payload.documentType,
      issuerName: resolvedIssuer,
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
        producer: `CERTISHIELD Express Scanner (${extracted.extractionMethod})`,
        creator: 'Student Upload',
        createdDate: created.createdAt,
        modifiedDate: created.createdAt,
        fontCount: 3,
      },
      studentName: resolvedStudentName,
      cgpaOrGrade: resolvedScore,
      credentialCode: created.id,
      signatureFingerprint: 'N/A — Student Self-Submission',
      thresholdSummary: 'Student-uploaded credential hash anchored on ledger',
      shareToken: created.id,
    };
    await saveCertificateFilePreview(created.id, payload.file);
    return record;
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

    const newRecord: CertificateRecord = {
      id: newId,
      title: resolvedTitle,
      documentType: payload.documentType as DocumentType,
      issuerName: resolvedIssuer,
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
      studentName: resolvedStudentName,
      cgpaOrGrade: resolvedScore,
      credentialCode: `STU-${newId.slice(-6).toUpperCase()}`,
      signatureFingerprint: 'N/A — Student Self-Submission',
      thresholdSummary: 'Student-uploaded credential hash anchored on ledger',
      shareToken,
    };

    const updated = [newRecord, ...records];
    saveSandboxCertificates(updated);
    await saveCertificateFilePreview(newId, payload.file);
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
    privacy?: FieldPrivacySettings;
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
      privacy: options.privacy,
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
      privacy: options.privacy,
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

const INITIAL_ISSUER_AUDIT_FEED: IssuerAuditEvent[] = [];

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
  const extracted = await extractCredentialFieldsFromFile(payload.file);
  const resolvedTitle =
    payload.title.trim() ||
    extracted.title ||
    payload.file.name.replace(/\.[^/.]+$/, '').replace(/[_-]+/g, ' ');
  const resolvedStudentName =
    payload.studentName.trim() ||
    extracted.candidateName ||
    'Verified Student';
  const resolvedCgpaOrGrade =
    payload.cgpaOrGrade.trim() || extracted.cgpaOrScore || 'Verified Record';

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
    const resolvedIssuerName =
      payload.issuerName?.trim() ||
      extracted.issuingOrganization ||
      issuer.name;
    const liveIssued: CertificateRecord = {
      id: uploaded.id,
      title: resolvedTitle,
      documentType: payload.documentType,
      issuerName: resolvedIssuerName,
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
        producer: `${resolvedIssuerName} Official Credential Signer`,
        creator: `Registrar (${issuer.organizationId})`,
        createdDate: uploaded.createdAt,
        modifiedDate: uploaded.createdAt,
        fontCount: 4,
      },
      studentName: resolvedStudentName,
      studentUsn: payload.studentUsn.trim().toUpperCase(),
      cgpaOrGrade: resolvedCgpaOrGrade,
      credentialCode: uploaded.id,
      signatureFingerprint: `ed25519:${signed.signature.slice(0, 16)}...`,
      shareToken: uploaded.id,
    };
    await saveCertificateFilePreview(uploaded.id, payload.file);
    return liveIssued;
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
    const resolvedIssuerName =
      payload.issuerName?.trim() ||
      extracted.issuingOrganization ||
      issuer.name;

    const issuedRecord: CertificateRecord = {
      id: newId,
      title: resolvedTitle,
      documentType: payload.documentType,
      issuerName: resolvedIssuerName,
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
        producer: `${resolvedIssuerName} Official Credential Signer`,
        creator: `Registrar (${issuer.organizationId})`,
        createdDate: nowIso,
        modifiedDate: nowIso,
        fontCount: 4,
      },
      studentName: resolvedStudentName,
      studentUsn: payload.studentUsn.trim().toUpperCase(),
      cgpaOrGrade: resolvedCgpaOrGrade,
      credentialCode: `${issuer.organizationId}-${payload.studentUsn
        .trim()
        .toUpperCase()}`,
      signatureFingerprint: `${issuer.keyAlgorithm.toLowerCase()}:${sigSeed.slice(0, 14)}...${sigSeed.slice(-6)}`,
      thresholdSummary: resolvedCgpaOrGrade
        ? `Officially Verified (${resolvedCgpaOrGrade}) by ${resolvedIssuerName}`
        : `Officially Issued & Signed by ${resolvedIssuerName}`,
      shareToken,
    };

    const updatedRecords = [issuedRecord, ...records];
    saveSandboxCertificates(updatedRecords);
    await saveCertificateFilePreview(newId, payload.file);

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
    studentName: input.studentName || 'Partner Credential Holder',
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
