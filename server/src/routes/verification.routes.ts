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
import { certificateRepository } from '../repositories/certificates.js';
import { createAuditLog } from '../services/audit/audit.js';
import { retrieveCertificate } from '../services/storage/storage.js';
import { verificationRecordRepository } from '../repositories/verificationRecords.js';

export const verificationRouter = Router(); verificationRouter.use(authenticateUser);
const signedRecord = (c: { id: string; sha256: string; issuerId?: string; ownerId: string; createdAt: string; metadata?: Record<string, unknown> }) => ({ id: c.id, sha256: c.sha256, issuerId: c.issuerId ?? null, ownerId: c.ownerId, createdAt: c.createdAt, metadata: c.metadata ?? {} });
async function signatureStatus(c: Parameters<typeof signedRecord>[0]) {
  const signature = await signatureRepository.get(c.id);
  if (!signature) return { signature: 'UNSIGNED', issuer: 'ISSUER_UNVERIFIED' } as const;
  const key = await issuerKeyRepository.get(signature.keyId);
  let state = validateIssuerTrust({ signature: signature.signature, knownIssuer: Boolean(key), publicKey: key?.publicKey, revoked: key?.status === 'REVOKED' || key?.status === 'DISABLED', record: signedRecord(c) });
  if (state === 'SIGNATURE_VALID' && !canonicalCertificate(signature.signedPayload).equals(canonicalCertificate(signedRecord(c)))) state = 'SIGNATURE_INVALID';
  return { signature: state, issuer: state === 'SIGNATURE_VALID' ? 'ISSUER_TRUSTED' : 'ISSUER_UNVERIFIED' };
}
verificationRouter.post('/hash', pdfUpload.single('file'), async (req, res, next) => { try { if (!req.file) return res.status(400).json({ error: 'PDF file field is required' }); validatePdfBuffer(req.file.buffer); res.json({ sha256: generateFileHash(req.file.buffer) }); } catch (e) { next(e); } });
verificationRouter.post('/:id', authorizeCertificateSharing, pdfUpload.single('file'), async (req, res, next) => { try { const c = res.locals.certificate; let check = { match: false, actualHash: '' }; if (req.file) { validatePdfBuffer(req.file.buffer); check = verifyDocumentIntegrity(c.sha256, req.file.buffer); } else { const { retrieveCertificate } = await import('../services/storage/storage.js'); check = verifyDocumentIntegrity(c.sha256, await retrieveCertificate(c.storageKey)); }
    const trust = await signatureStatus(c); const file = req.file?.buffer ?? await retrieveCertificate(c.storageKey); const fraud = await generateFraudAnalysisReport(file, { certificateId: c.id, allowExternalAi: req.body?.allowExternalAi === true || req.body?.allowExternalAi === 'true', duplicateContentIndex: documentContentIndex });
    if (check.match) await ledgerRepository.add({ certificateId: c.id, fingerprint: check.actualHash, ...(trust.issuer === 'ISSUER_TRUSTED' ? { issuerRef: c.issuerId } : {}), eventType: 'CERTIFICATE_VERIFIED' });
    const ledger = await ledgerRepository.verify();
    const ledgerStatus = ledger.valid ? 'LEDGER_VALID' : 'LEDGER_INVALID';
    const reviewRequired = !check.match || trust.signature !== 'SIGNATURE_VALID' || !ledger.valid || c.status === 'REVOKED' || fraud.manualReviewRecommended;
    await verificationRecordRepository.record({
      certificateId: c.id,
      actorId: req.user!.id,
      result: { integrity: check.match ? 'VERIFIED' : 'FAILED', actualHash: check.actualHash, ...trust, ledger: ledgerStatus, revocation: c.status, reviewRequired }
    });
    await createAuditLog({ actorId: req.user!.id, action: 'CERTIFICATE_VERIFICATION', targetId: c.id, outcome: check.match ? 'SUCCESS' : 'FAILURE', metadata: { actualHash: check.actualHash, integrity: check.match } });
    return res.json({ certificateId: c.id, fingerprint: { registered: c.sha256, submitted: check.actualHash, status: check.match ? 'INTEGRITY_VERIFIED' : 'INTEGRITY_FAILED' }, ...trust, ledger: ledgerStatus, revocation: c.status === 'REVOKED' ? 'REVOKED' : 'NOT_REVOKED', fraud, reviewRequired, status: c.status === 'REVOKED' ? 'REVIEW_REQUIRED' : undefined });
  } catch (e) { next(e); } });
verificationRouter.get('/:id/report', authorizeCertificateSharing, async (req, res, next) => { try { const c = res.locals.certificate; const document = await retrieveCertificate(c.storageKey); const integrity = verifyDocumentIntegrity(c.sha256, document); const trust = await signatureStatus(c); const ledger = await ledgerRepository.verify(); const fraud = await generateFraudAnalysisReport(document, { certificateId: c.id, duplicateContentIndex: documentContentIndex }); const reviewRequired = !integrity.match || trust.signature !== 'SIGNATURE_VALID' || !ledger.valid || c.status === 'REVOKED' || fraud.manualReviewRecommended; await verificationRecordRepository.record({ certificateId: c.id, actorId: req.user!.id, result: { integrity: integrity.match ? 'VERIFIED' : 'FAILED', actualHash: integrity.actualHash, ...trust, ledgerValid: ledger.valid, revocation: c.status, reviewRequired } }); res.json({ certificateId: c.id, fingerprint: { registered: c.sha256, submitted: integrity.actualHash, status: integrity.match ? 'INTEGRITY_VERIFIED' : 'INTEGRITY_FAILED' }, ...trust, ledger, fraud, reviewRequired, revocation: c.status, audit: 'See /api/audit/logs (authorized)' }); } catch (e) { next(e); } });
