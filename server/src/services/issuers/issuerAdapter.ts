export type IssuerRetrievalStatus =
  | 'VERIFIED_RECORD_FOUND'
  | 'NOT_FOUND'
  | 'BLOCKED_OR_ANTI_BOT'
  | 'DYNAMIC_OR_UNPARSEABLE'
  | 'URL_REJECTED'
  | 'NETWORK_ERROR'
  | 'NO_VERIFICATION_URL';

export interface ExtractedFieldValue {
  raw: string;
  normalized: string;
  source: 'PDF_TEXT' | 'OCR' | 'QR_CODE' | 'PDF_ANNOTATION';
  confidence?: number;
}

export interface ExtractedCertificateInfo {
  holderName: ExtractedFieldValue | null;
  courseName: ExtractedFieldValue | null;
  certificateId: ExtractedFieldValue | null;
  issuerName: ExtractedFieldValue | null;
  issueDate: ExtractedFieldValue | null;
  verificationUrls: string[];
  qrDecodedUrls: string[];
  rawTextPreview: string;
  ocrTextPreview?: string;
  textSource: 'PDF_PARSE' | 'PDF_LITERAL_FALLBACK' | 'OCR' | 'UNAVAILABLE';
}

export interface OfficialCredentialRecord {
  holderName: string | null;
  courseName: string | null;
  certificateId: string | null;
  issuer: string | null;
  credentialStatus: 'ACTIVE' | 'REVOKED' | 'UNKNOWN';
}

export interface IssuerVerificationResult {
  adapterId: string;
  issuerDisplayName: string;
  verificationUrl: string | null;
  finalUrl: string | null;
  httpStatus: number | null;
  retrievalStatus: IssuerRetrievalStatus;
  officialRecord: OfficialCredentialRecord | null;
  explanation: string;
  securityWarnings: string[];
  retrievedAt: string;
}

export interface IssuerAdapterOptions {
  timeoutMs?: number;
  maxBytes?: number;
  fetchFn?: typeof fetch;
  dnsLookup?: (hostname: string) => Promise<Array<{ address: string; family: number }>>;
}

export interface IssuerVerificationAdapter {
  readonly adapterId: string;
  readonly issuerDisplayName: string;
  supports(url: string): boolean;
  verify(url: string, options?: IssuerAdapterOptions): Promise<IssuerVerificationResult>;
}
