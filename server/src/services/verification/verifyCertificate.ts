import { generateFileHash, verifyDocumentIntegrity } from '../hashing/hash.js';
import { canonicalCertificate, validateIssuerTrust, type TrustState } from '../signatures/ed25519.js';
import { generateFraudAnalysisReport, type DuplicateContentIndex, type OcrProvider, type PdfParserAdapter } from '../fraud-detection/analyze.js';
import { extractCertificateInformation } from '../issuers/certificateExtractor.js';
import { CourseraVerificationAdapter } from '../issuers/courseraAdapter.js';
import type {
  ExtractedCertificateInfo,
  IssuerAdapterOptions,
  IssuerVerificationAdapter,
  IssuerVerificationResult,
} from '../issuers/issuerAdapter.js';
import { compareCredentialRecords, type CredentialComparisonReport } from './comparisonEngine.js';
import { comparePdfPixelsWithTrustedOriginal, type PixelComparisonResult } from '../forensics/pixelComparison.js';
import type { Certificate } from '../../types/index.js';
import type { SignatureRecord } from '../../repositories/signatures.js';
import type { IssuerKeyRecord } from '../../repositories/issuerKeys.js';

export type FinalVerificationStatus = 'VERIFIED' | 'SUSPICIOUS' | 'INCONCLUSIVE';

export interface ExplainableFinding {
  checkName: string;
  status: 'PASS' | 'FAIL' | 'WARN' | 'INCONCLUSIVE' | 'UNAVAILABLE';
  severity: 'LOW' | 'MEDIUM' | 'HIGH';
  evidence: string;
  explanation: string;
  performed: boolean;
}

export interface CompleteVerificationReport {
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
    status: TrustState | 'UNSIGNED';
    issuerTrust: 'ISSUER_TRUSTED' | 'ISSUER_UNVERIFIED';
    algorithm: string | null;
    keyId: string | null;
    explanation: string;
  };
  extractedDetails: ExtractedCertificateInfo;
  officialVerification: IssuerVerificationResult;
  comparison: CredentialComparisonReport;
  forensics: {
    analysisStatus: string;
    riskScore: number;
    riskClassification: string;
    manualReviewRecommended: boolean;
    metadata: Record<string, unknown>;
    anomalies: Array<{ code: string; severity: string; evidence: string; explanation: string }>;
    explanation: string;
  };
  pixelComparison: PixelComparisonResult;
  findings: ExplainableFinding[];
}

export interface RunVerificationOptions {
  certificate?: Certificate;
  signature?: SignatureRecord;
  issuerKey?: IssuerKeyRecord;
  trustedOriginalPdf?: Buffer;
  trustedOriginalHash?: string;
  ledgerValid?: boolean;
  allowExternalAi?: boolean;
  duplicateContentIndex?: DuplicateContentIndex;
  parser?: PdfParserAdapter;
  ocrProvider?: OcrProvider;
  adapters?: IssuerVerificationAdapter[];
  adapterOptions?: IssuerAdapterOptions;
}

const signedRecord = (c: Certificate) => ({
  id: c.id,
  sha256: c.sha256,
  issuerId: c.issuerId ?? null,
  ownerId: c.ownerId,
  createdAt: c.createdAt,
  metadata: c.metadata ?? {},
});

export async function runCompleteCertificateVerification(
  certificateId: string,
  pdfBuffer: Buffer,
  options: RunVerificationOptions = {}
): Promise<CompleteVerificationReport> {
  const verifiedAt = new Date().toISOString();
  const uploadedFileHash = generateFileHash(pdfBuffer);
  const registeredHash = options.certificate?.sha256 ?? null;
  const integrityMatch = registeredHash ? verifyDocumentIntegrity(registeredHash, pdfBuffer).match : true;
  const trustedOriginalHash = options.trustedOriginalHash ?? null;
  const trustedOriginalMatch = trustedOriginalHash
    ? verifyDocumentIntegrity(trustedOriginalHash, pdfBuffer).match
    : null;

  // 1. Digital signature verification (never claim valid if unsigned)
  let sigStatus: TrustState | 'UNSIGNED' = 'UNSIGNED';
  let issuerTrust: 'ISSUER_TRUSTED' | 'ISSUER_UNVERIFIED' = 'ISSUER_UNVERIFIED';
  let sigExplanation = 'No issuer digital signature is attached to this credential.';

  if (options.signature && options.certificate) {
    const key = options.issuerKey;
    let state = validateIssuerTrust({
      signature: options.signature.signature,
      knownIssuer: Boolean(key),
      publicKey: key?.publicKey,
      revoked: key?.status === 'REVOKED' || key?.status === 'DISABLED',
      record: signedRecord(options.certificate),
    });
    if (
      state === 'SIGNATURE_VALID' &&
      !canonicalCertificate(options.signature.signedPayload).equals(
        canonicalCertificate(signedRecord(options.certificate))
      )
    ) {
      state = 'SIGNATURE_INVALID';
    }
    sigStatus = state;
    issuerTrust = state === 'SIGNATURE_VALID' ? 'ISSUER_TRUSTED' : 'ISSUER_UNVERIFIED';
    sigExplanation =
      state === 'SIGNATURE_VALID'
        ? 'Ed25519 digital signature verified against a registered, active issuer public key.'
        : 'Attached Ed25519 signature failed verification or its signing key is revoked/untrusted.';
  }

  // 2. PDF forensics & OCR
  const fraud = await generateFraudAnalysisReport(pdfBuffer, {
    certificateId,
    allowExternalAi: options.allowExternalAi,
    duplicateContentIndex: options.duplicateContentIndex,
    parser: options.parser,
    ocrProvider: options.ocrProvider,
  });

  // 3. Certificate info & URL/QR extraction
  const extractedDetails = await extractCertificateInformation(pdfBuffer, {
    parser: options.parser,
    ocrProvider: options.ocrProvider,
  });

  // 4. Official issuer verification (Coursera adapter + extensible adapter registry)
  const adapters: IssuerVerificationAdapter[] = options.adapters ?? [new CourseraVerificationAdapter()];
  const candidateUrls = extractedDetails.verificationUrls;
  let officialVerification: IssuerVerificationResult;

  if (!candidateUrls.length) {
    officialVerification = {
      adapterId: 'none',
      issuerDisplayName: extractedDetails.issuerName?.raw ?? 'Unknown',
      verificationUrl: null,
      finalUrl: null,
      httpStatus: null,
      retrievalStatus: 'NO_VERIFICATION_URL',
      officialRecord: null,
      explanation: 'No verification URL was found inside the uploaded PDF or QR codes.',
      securityWarnings: [],
      retrievedAt: verifiedAt,
    };
  } else {
    const primaryUrl = candidateUrls[0]!;
    const matchingAdapter = adapters.find(adapter => adapter.supports(primaryUrl));
    if (matchingAdapter) {
      officialVerification = await matchingAdapter.verify(primaryUrl, options.adapterOptions);
    } else {
      officialVerification = {
        adapterId: 'unsupported-url-filter',
        issuerDisplayName: 'Unapproved External Domain',
        verificationUrl: primaryUrl,
        finalUrl: null,
        httpStatus: null,
        retrievalStatus: 'URL_REJECTED',
        officialRecord: null,
        explanation: `Verification URL "${primaryUrl}" does not match any allowlisted official issuer domain.`,
        securityWarnings: [`Blocked unapproved external verification URL: ${primaryUrl}`],
        retrievedAt: verifiedAt,
      };
    }
  }

  // 5. Credential comparison engine
  const comparison = compareCredentialRecords(officialVerification.officialRecord, extractedDetails);

  // 6. Pixel-level image comparison (only when trusted original PDF is provided)
  const pixelComparison = await comparePdfPixelsWithTrustedOriginal(
    pdfBuffer,
    options.trustedOriginalPdf
  );

  // 7. Build explainable findings
  const findings: ExplainableFinding[] = [];

  findings.push({
    checkName: 'SHA-256 File Fingerprint',
    status: !integrityMatch || trustedOriginalMatch === false ? 'FAIL' : 'PASS',
    severity: !integrityMatch || trustedOriginalMatch === false ? 'HIGH' : 'LOW',
    evidence: `uploaded=${uploadedFileHash}${trustedOriginalHash ? `; trustedOriginal=${trustedOriginalHash}` : ''}`,
    explanation:
      trustedOriginalMatch === false
        ? 'Uploaded PDF bytes do not match the trusted original file hash.'
        : !integrityMatch
          ? 'Uploaded PDF bytes do not match the stored certificate SHA-256 fingerprint.'
          : 'SHA-256 fingerprint computed cleanly. Note: hashing fingerprints the exact file and cannot establish issuer authenticity by itself.',
    performed: true,
  });

  findings.push({
    checkName: 'Ed25519 Digital Signature',
    status:
      sigStatus === 'SIGNATURE_VALID'
        ? 'PASS'
        : sigStatus === 'SIGNATURE_INVALID'
          ? 'FAIL'
          : 'UNAVAILABLE',
    severity: sigStatus === 'SIGNATURE_INVALID' ? 'HIGH' : 'LOW',
    evidence: options.signature ? `keyId=${options.signature.keyId}; status=${sigStatus}` : 'No signature record',
    explanation: sigExplanation,
    performed: Boolean(options.signature),
  });

  findings.push({
    checkName: 'Verification URL Security',
    status:
      officialVerification.retrievalStatus === 'URL_REJECTED'
        ? 'FAIL'
        : officialVerification.verificationUrl
          ? 'PASS'
          : 'INCONCLUSIVE',
    severity: officialVerification.retrievalStatus === 'URL_REJECTED' ? 'HIGH' : 'LOW',
    evidence: officialVerification.verificationUrl ?? 'No URL extracted',
    explanation:
      officialVerification.retrievalStatus === 'URL_REJECTED'
        ? officialVerification.explanation
        : officialVerification.verificationUrl
          ? 'Verification URL passed HTTPS, hostname allowlist, and anti-SSRF validation.'
          : 'No verification URL was present in PDF text, annotations, or QR codes.',
    performed: Boolean(officialVerification.verificationUrl),
  });

  findings.push({
    checkName: 'Official Issuer Retrieval',
    status:
      officialVerification.retrievalStatus === 'VERIFIED_RECORD_FOUND'
        ? 'PASS'
        : officialVerification.retrievalStatus === 'URL_REJECTED'
          ? 'FAIL'
          : 'INCONCLUSIVE',
    severity:
      officialVerification.retrievalStatus === 'URL_REJECTED'
        ? 'HIGH'
        : officialVerification.retrievalStatus === 'VERIFIED_RECORD_FOUND'
          ? 'LOW'
          : 'MEDIUM',
    evidence: `status=${officialVerification.retrievalStatus}; http=${officialVerification.httpStatus ?? 'N/A'}`,
    explanation: officialVerification.explanation,
    performed: officialVerification.retrievalStatus !== 'NO_VERIFICATION_URL',
  });

  findings.push({
    checkName: 'Credential Field Comparison',
    status:
      comparison.overallStatus === 'MATCH'
        ? 'PASS'
        : comparison.overallStatus === 'MISMATCH'
          ? 'FAIL'
          : 'INCONCLUSIVE',
    severity: comparison.overallStatus === 'MISMATCH' ? 'HIGH' : 'MEDIUM',
    evidence: comparison.mismatchedFields.length
      ? `Mismatched: ${comparison.mismatchedFields.join(', ')}`
      : comparison.summary,
    explanation: comparison.summary,
    performed: Boolean(officialVerification.officialRecord),
  });

  // Check QR URL vs printed text URL consistency
  if (extractedDetails.qrDecodedUrls.length && candidateUrls.length) {
    const qrSet = new Set(extractedDetails.qrDecodedUrls);
    const mismatch = candidateUrls.some(u => !qrSet.has(u));
    if (mismatch) {
      findings.push({
        checkName: 'QR Code URL Consistency',
        status: 'WARN',
        severity: 'MEDIUM',
        evidence: `QR=${extractedDetails.qrDecodedUrls.join(', ')}; Text=${candidateUrls.join(', ')}`,
        explanation: 'QR code URL differs from another URL found in the PDF.',
        performed: true,
      });
    }
  }

  findings.push({
    checkName: 'PDF Forensic Analysis',
    status:
      fraud.anomalies.some(a => a.severity === 'HIGH')
        ? 'FAIL'
        : fraud.anomalies.length > 0
          ? 'WARN'
          : 'PASS',
    severity: fraud.anomalies.some(a => a.severity === 'HIGH') ? 'HIGH' : 'LOW',
    evidence: `riskScore=${fraud.score}; anomalies=${fraud.anomalies.length}`,
    explanation: fraud.explanation,
    performed: true,
  });

  findings.push({
    checkName: 'Pixel-Level Image Comparison',
    status:
      pixelComparison.status === 'UNAVAILABLE'
        ? 'UNAVAILABLE'
        : (pixelComparison.ssim ?? 1) < 0.9
          ? 'WARN'
          : 'PASS',
    severity: (pixelComparison.ssim ?? 1) < 0.9 ? 'MEDIUM' : 'LOW',
    evidence:
      pixelComparison.status === 'COMPLETED'
        ? `ssim=${pixelComparison.ssim}; diffRatio=${pixelComparison.pixelDifferenceRatio}`
        : 'No trusted original PDF available',
    explanation: pixelComparison.explanation,
    performed: pixelComparison.status === 'COMPLETED',
  });

  // 8. Determine Final Verification Status (VERIFIED | SUSPICIOUS | INCONCLUSIVE)
  let finalStatus: FinalVerificationStatus;
  let finalExplanation: string;

  const hasHighSeverityForensic = fraud.anomalies.some(a => a.severity === 'HIGH');
  const hasStrongSuspicion =
    comparison.overallStatus === 'MISMATCH' ||
    sigStatus === 'SIGNATURE_INVALID' ||
    sigStatus === 'KEY_REVOKED' ||
    !integrityMatch ||
    trustedOriginalMatch === false ||
    options.certificate?.status === 'REVOKED' ||
    options.ledgerValid === false ||
    officialVerification.retrievalStatus === 'URL_REJECTED' ||
    hasHighSeverityForensic;

  if (hasStrongSuspicion) {
    finalStatus = 'SUSPICIOUS';
    if (comparison.overallStatus === 'MISMATCH') {
      const nameMismatch = comparison.fields.find(f => f.field === 'holderName' && f.status === 'MISMATCH');
      finalExplanation = nameMismatch
        ? `Suspicious: Uploaded certificate name ("${nameMismatch.uploadedValue}") does not match the official ${officialVerification.issuerDisplayName} credential ("${nameMismatch.officialValue}").`
        : `Suspicious: ${comparison.summary}`;
    } else if (officialVerification.retrievalStatus === 'URL_REJECTED') {
      finalExplanation = `Suspicious: ${officialVerification.explanation}`;
    } else if (sigStatus === 'SIGNATURE_INVALID') {
      finalExplanation = 'Suspicious: Cryptographic Ed25519 signature verification failed.';
    } else if (options.certificate?.status === 'REVOKED') {
      finalExplanation = 'Suspicious: This credential has been revoked.';
    } else if (!integrityMatch || trustedOriginalMatch === false) {
      finalExplanation = 'Suspicious: Document SHA-256 fingerprint does not match the expected original file.';
    } else {
      finalExplanation = 'Suspicious: High-severity PDF structural or active-content manipulation indicators were detected.';
    }
  } else if (
    (officialVerification.retrievalStatus === 'VERIFIED_RECORD_FOUND' && comparison.overallStatus === 'MATCH') ||
    (sigStatus === 'SIGNATURE_VALID' && integrityMatch)
  ) {
    finalStatus = 'VERIFIED';
    finalExplanation =
      officialVerification.retrievalStatus === 'VERIFIED_RECORD_FOUND'
        ? `Verified: Uploaded certificate details match the official ${officialVerification.issuerDisplayName} credential record with no contradicting manipulation evidence.`
        : 'Verified: Trusted issuer Ed25519 signature and document integrity were confirmed.';
  } else {
    finalStatus = 'INCONCLUSIVE';
    finalExplanation =
      officialVerification.retrievalStatus === 'NO_VERIFICATION_URL'
        ? 'Inconclusive: No trusted verification URL or issuer cryptographic signature is available to confirm authenticity.'
        : `Inconclusive: ${officialVerification.explanation}`;
  }

  return {
    certificateId,
    finalStatus,
    finalExplanation,
    verifiedAt,
    verificationSource: officialVerification.adapterId !== 'none' ? officialVerification.adapterId : 'local-forensics-only',
    sha256: {
      uploadedFileHash,
      registeredHash,
      trustedOriginalHash,
      fileSizeBytes: pdfBuffer.length,
      integrityMatch,
      trustedOriginalMatch,
      explanation:
        'SHA-256 fingerprints the exact uploaded bytes; a valid hash alone never proves issuer authenticity.',
    },
    digitalSignature: {
      status: sigStatus,
      issuerTrust,
      algorithm: options.signature ? 'Ed25519' : null,
      keyId: options.signature?.keyId ?? null,
      explanation: sigExplanation,
    },
    extractedDetails,
    officialVerification,
    comparison,
    forensics: {
      analysisStatus: fraud.analysisStatus,
      riskScore: fraud.score,
      riskClassification: fraud.classification,
      manualReviewRecommended: fraud.manualReviewRecommended,
      metadata: fraud.metadata,
      anomalies: fraud.anomalies.map(a => ({
        code: a.code,
        severity: a.severity,
        evidence: a.evidence,
        explanation: a.explanation,
      })),
      explanation: fraud.explanation,
    },
    pixelComparison,
    findings,
  };
}
