import { Router } from 'express';
import { authenticateUser } from '../middleware/authenticate.js';
import { authorizeCertificateSharing } from '../middleware/authorize.js';
import { pdfUpload, validatePdfBuffer } from '../middleware/uploadSecurity.js';
import { generateFileHash, verifyDocumentIntegrity } from '../services/hashing/hash.js';
import { canonicalCertificate, validateIssuerTrust } from '../services/signatures/ed25519.js';
import { issuerKeyRepository } from '../repositories/issuerKeys.js';
import { signatureRepository } from '../repositories/signatures.js';
import { ledgerRepository } from '../services/blockchain/ledger.js';
import { generateFraudAnalysisReport } from '../services/fraud-detection/analyze.js';
import { documentContentIndex } from '../repositories/documentContent.js';
import { verificationRecordRepository } from '../repositories/verificationRecords.js';
import { createAuditLog } from '../services/audit/audit.js';
import { retrieveCertificate } from '../services/storage/storage.js';
import { shareRepository } from '../repositories/shares.js';
import { runCompleteCertificateVerification, type CompleteVerificationReport } from '../services/verification/verifyCertificate.js';
import { redactVerificationReportForShare } from '../services/verification/redactReport.js';

export const verificationRouter = Router();
verificationRouter.use(authenticateUser);

const signedRecord = (c: { id: string; sha256: string; issuerId?: string; ownerId: string; createdAt: string; metadata?: Record<string, unknown> }) => ({
  id: c.id,
  sha256: c.sha256,
  issuerId: c.issuerId ?? null,
  ownerId: c.ownerId,
  createdAt: c.createdAt,
  metadata: c.metadata ?? {},
});

async function signatureStatus(c: Parameters<typeof signedRecord>[0]) {
  const signature = await signatureRepository.get(c.id);
  if (!signature) return { signature: 'UNSIGNED', issuer: 'ISSUER_UNVERIFIED', signatureRecord: undefined, issuerKey: undefined } as const;
  const key = await issuerKeyRepository.get(signature.keyId);
  let state = validateIssuerTrust({
    signature: signature.signature,
    knownIssuer: Boolean(key),
    publicKey: key?.publicKey,
    revoked: key?.status === 'REVOKED' || key?.status === 'DISABLED',
    record: signedRecord(c),
  });
  if (state === 'SIGNATURE_VALID' && !canonicalCertificate(signature.signedPayload).equals(canonicalCertificate(signedRecord(c)))) {
    state = 'SIGNATURE_INVALID';
  }
  return {
    signature: state,
    issuer: state === 'SIGNATURE_VALID' ? 'ISSUER_TRUSTED' : 'ISSUER_UNVERIFIED',
    signatureRecord: signature,
    issuerKey: key,
  } as const;
}

verificationRouter.post('/hash', pdfUpload.single('file'), async (req, res, next) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'PDF file field is required' });
    validatePdfBuffer(req.file.buffer);
    res.json({ sha256: generateFileHash(req.file.buffer) });
  } catch (e) {
    next(e);
  }
});

verificationRouter.post('/:id', authorizeCertificateSharing, pdfUpload.single('file'), async (req, res, next) => {
  try {
    const c = res.locals.certificate;
    let check = { match: false, actualHash: '' };
    const storedDoc = req.file ? undefined : await retrieveCertificate(c.storageKey);
    const file = req.file?.buffer ?? storedDoc!;
    if (req.file) {
      validatePdfBuffer(req.file.buffer);
      check = verifyDocumentIntegrity(c.sha256, req.file.buffer);
    } else {
      check = verifyDocumentIntegrity(c.sha256, file);
    }

    const trust = await signatureStatus(c);
    const fraud = await generateFraudAnalysisReport(file, {
      certificateId: c.id,
      allowExternalAi: req.body?.allowExternalAi === true || req.body?.allowExternalAi === 'true',
      duplicateContentIndex: documentContentIndex,
    });

    if (check.match) {
      await ledgerRepository.add({
        certificateId: c.id,
        fingerprint: check.actualHash,
        ...(trust.issuer === 'ISSUER_TRUSTED' ? { issuerRef: c.issuerId } : {}),
        eventType: 'CERTIFICATE_VERIFIED',
      });
    }
    const ledger = await ledgerRepository.verify();

    const completeReport = await runCompleteCertificateVerification(c.id, file, {
      certificate: c,
      signature: trust.signatureRecord,
      issuerKey: trust.issuerKey,
      ledgerValid: ledger.valid,
      allowExternalAi: req.body?.allowExternalAi === true || req.body?.allowExternalAi === 'true',
      duplicateContentIndex: documentContentIndex,
    });

    try {
      await verificationRecordRepository.record({
        certificateId: c.id,
        actorId: req.user!.id,
        result: completeReport as unknown as Record<string, unknown>,
      });
    } catch {
      // Do not fail verification response if persistence fails in non-critical contexts
    }

    await createAuditLog({
      actorId: req.user!.id,
      action: 'CERTIFICATE_VERIFICATION',
      targetId: c.id,
      outcome: check.match && completeReport.finalStatus !== 'SUSPICIOUS' ? 'SUCCESS' : 'FAILURE',
      metadata: {
        actualHash: check.actualHash,
        integrity: check.match,
        finalStatus: completeReport.finalStatus,
      },
    });

    const ledgerStatus = ledger.valid ? 'LEDGER_VALID' : 'LEDGER_INVALID';
    const reviewRequired =
      !check.match ||
      trust.signature !== 'SIGNATURE_VALID' ||
      !ledger.valid ||
      c.status === 'REVOKED' ||
      fraud.manualReviewRecommended ||
      completeReport.finalStatus !== 'VERIFIED';

    const share = req.user!.role === 'RECRUITER' ? await shareRepository.getActive(c.id, req.user!.id) : undefined;
    const responseReport =
      req.user!.role === 'RECRUITER'
        ? redactVerificationReportForShare(completeReport, share?.privacySettings)
        : completeReport;

    return res.json({
      certificateId: c.id,
      fingerprint: {
        registered: c.sha256,
        submitted: check.actualHash,
        status: check.match ? 'INTEGRITY_VERIFIED' : 'INTEGRITY_FAILED',
      },
      signature: trust.signature,
      issuer: trust.issuer,
      ledger: ledgerStatus,
      revocation: c.status === 'REVOKED' ? 'REVOKED' : 'NOT_REVOKED',
      fraud,
      reviewRequired,
      status: c.status === 'REVOKED' ? 'REVIEW_REQUIRED' : undefined,
      report: responseReport,
    });
  } catch (e) {
    next(e);
  }
});

verificationRouter.get('/:id/report', authorizeCertificateSharing, async (req, res, next) => {
  try {
    const c = res.locals.certificate;
    const latest = await verificationRecordRepository.getLatestByCertificate(c.id);
    const document = await retrieveCertificate(c.storageKey);
    const integrity = verifyDocumentIntegrity(c.sha256, document);
    const trust = await signatureStatus(c);
    const ledger = await ledgerRepository.verify();
    const fraud = await generateFraudAnalysisReport(document, {
      certificateId: c.id,
      duplicateContentIndex: documentContentIndex,
    });

    const completeReport =
      (latest?.result as CompleteVerificationReport | undefined) ??
      (await runCompleteCertificateVerification(c.id, document, {
        certificate: c,
        signature: trust.signatureRecord,
        issuerKey: trust.issuerKey,
        ledgerValid: ledger.valid,
        duplicateContentIndex: documentContentIndex,
      }));

    const share = req.user!.role === 'RECRUITER' ? await shareRepository.getActive(c.id, req.user!.id) : undefined;
    const responseReport =
      req.user!.role === 'RECRUITER'
        ? redactVerificationReportForShare(completeReport, share?.privacySettings)
        : completeReport;

    const reviewRequired =
      !integrity.match ||
      trust.signature !== 'SIGNATURE_VALID' ||
      !ledger.valid ||
      c.status === 'REVOKED' ||
      fraud.manualReviewRecommended;

    await createAuditLog({
      actorId: req.user!.id,
      action: 'VERIFICATION_REPORT_VIEW',
      targetId: c.id,
      outcome: 'SUCCESS',
    });

    res.json({
      certificateId: c.id,
      fingerprint: {
        registered: c.sha256,
        submitted: integrity.actualHash,
        status: integrity.match ? 'INTEGRITY_VERIFIED' : 'INTEGRITY_FAILED',
      },
      signature: trust.signature,
      issuer: trust.issuer,
      ledger,
      fraud,
      reviewRequired,
      revocation: c.status,
      audit: 'See /api/audit/logs (authorized)',
      report: responseReport,
    });
  } catch (e) {
    next(e);
  }
});
