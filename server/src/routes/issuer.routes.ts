import { Router } from 'express';
import { createHash, createPublicKey } from 'node:crypto';
import { authenticateUser } from '../middleware/authenticate.js';
import { authorizeRole } from '../middleware/authorize.js';
import { canonicalCertificate, validateIssuerTrust, verifyKeyRegistrationProof } from '../services/signatures/ed25519.js';
import { privateKeyProvider, issuerSigningProvider } from '../services/signatures/keyVault.js';
import { issuerKeyRepository } from '../repositories/issuerKeys.js';
import { signatureRepository } from '../repositories/signatures.js';
import { certificateRepository } from '../repositories/certificates.js';
import { createAuditLog } from '../services/audit/audit.js';
import { ledgerRepository } from '../services/blockchain/ledger.js';
import { pdfUpload, validatePdfBuffer } from '../middleware/uploadSecurity.js';
import { uploadCertificate } from '../services/storage/storage.js';
import { generateFileHash } from '../services/hashing/hash.js';
import { randomUUID } from 'node:crypto';

export const issuerRouter = Router(); issuerRouter.use(authenticateUser);
const validPublicKey = (value: unknown): value is string => {
  if (typeof value !== 'string' || value.length > 4096) return false;
  try { return createPublicKey(value).asymmetricKeyType === 'ed25519'; } catch { return false; }
};
const signedFields = (certificate: { id: string; sha256: string; issuerId?: string; ownerId: string; createdAt: string; metadata?: Record<string, unknown> }) => ({ id: certificate.id, sha256: certificate.sha256, issuerId: certificate.issuerId ?? null, ownerId: certificate.ownerId, createdAt: certificate.createdAt, metadata: certificate.metadata ?? {} });
async function requireLocalPrivateKeyMatch(keyId: string, publicKey: string) {
  const privateKey = await privateKeyProvider.getPrivateKey(keyId);
  try {
    const derived = createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }).toString().trim();
    if (derived !== createPublicKey(publicKey).export({ type: 'spki', format: 'pem' }).toString().trim()) throw new Error('Registered public key does not match the locally protected private key');
  } finally { privateKey.fill(0); }
}

issuerRouter.post('/register-key', authorizeRole('ISSUER','SUPER_ADMIN'), async (req, res, next) => {
  try {
    const { keyId, publicKey, proof } = req.body as { keyId?: string; publicKey?: string; proof?: string };
    if (typeof keyId !== 'string' || !/^[a-zA-Z0-9_-]{1,100}$/.test(keyId)) return res.status(400).json({ error: 'A safe keyId is required' });
    if (!validPublicKey(publicKey)) return res.status(400).json({ error: 'A valid Ed25519 PEM publicKey is required' });
    if (!verifyKeyRegistrationProof(keyId, req.user!.id, publicKey, proof ?? '')) return res.status(400).json({ error: 'Public key proof of possession is invalid' });
    if (process.env.NODE_ENV !== 'production') await requireLocalPrivateKeyMatch(keyId, publicKey);
    const result = await issuerKeyRepository.register({ keyId, issuerId: req.user!.id, publicKey });
    await createAuditLog({ actorId: req.user!.id, action: 'ISSUER_KEY_REGISTER', targetId: keyId, outcome: 'SUCCESS' });
    return res.status(201).json({ keyId: result.keyId, status: result.status, createdAt: result.createdAt });
  } catch (e) { next(e); }
});

issuerRouter.post('/rotate-key', authorizeRole('ISSUER','SUPER_ADMIN'), async (req, res, next) => {
  try {
    const { keyId, publicKey, proof } = req.body as { keyId?: string; publicKey?: string; proof?: string };
    if (typeof keyId !== 'string' || !/^[a-zA-Z0-9_-]{1,100}$/.test(keyId)) return res.status(400).json({ error: 'A safe keyId is required' });
    if (!validPublicKey(publicKey)) return res.status(400).json({ error: 'A valid Ed25519 PEM publicKey is required' });
    if (!verifyKeyRegistrationProof(keyId, req.user!.id, publicKey, proof ?? '')) return res.status(400).json({ error: 'Public key proof of possession is invalid' });
    if (process.env.NODE_ENV !== 'production') await requireLocalPrivateKeyMatch(keyId, publicKey);
    const result = await issuerKeyRepository.rotate(req.user!.id, { keyId, publicKey });
    await createAuditLog({ actorId: req.user!.id, action: 'ISSUER_KEY_ROTATE', targetId: keyId, outcome: 'SUCCESS' });
    return res.status(201).json({ keyId: result.keyId, status: result.status, createdAt: result.createdAt });
  } catch (e) { next(e); }
});

issuerRouter.post('/keys/:keyId/revoke', authorizeRole('ISSUER','SUPER_ADMIN'), async (req, res, next) => {
  try {
    const key = await issuerKeyRepository.get(req.params.keyId as string);
    if (!key) return res.status(404).json({ error: 'Issuer key not found' });
    if (req.user!.role !== 'SUPER_ADMIN' && key.issuerId !== req.user!.id) return res.status(403).json({ error: 'Cannot revoke another issuer’s key' });
    const revoked = await issuerKeyRepository.revoke(key.keyId, key.issuerId);
    if (!revoked) return res.status(409).json({ error: 'Issuer key is not active' });
    await createAuditLog({ actorId: req.user!.id, action: 'ISSUER_KEY_REVOKE', targetId: key.keyId, outcome: 'SUCCESS' });
    return res.json({ keyId: key.keyId, status: 'REVOKED' });
  } catch (e) { next(e); }
});

issuerRouter.post('/:id/sign', authorizeRole('ISSUER','SUPER_ADMIN'), async (req, res, next) => {
  try {
    const certificate = await certificateRepository.get(req.params.id as string);
    if (!certificate) return res.status(404).json({ error: 'Certificate not found' });
    if (req.user!.role !== 'SUPER_ADMIN' && certificate.issuerId !== req.user!.id) return res.status(403).json({ error: 'Only the issuing organization may sign this certificate' });
    const key = await issuerKeyRepository.getActiveForIssuer(req.user!.role === 'SUPER_ADMIN' ? certificate.issuerId ?? '' : req.user!.id);
    if (!key) return res.status(409).json({ error: 'No active issuer signing key is registered' });
    const payload = signedFields(certificate);
    const signature = await issuerSigningProvider.sign(key.keyId, canonicalCertificate(payload));
    await signatureRepository.save({ certificateId: certificate.id, keyId: key.keyId, signature, signedPayload: payload, signedPayloadHash: createHash('sha256').update(canonicalCertificate(payload)).digest('hex'), signedAt: new Date().toISOString() });
    await createAuditLog({ actorId: req.user!.id, action: 'CERTIFICATE_SIGN', targetId: certificate.id, outcome: 'SUCCESS', metadata: { keyId: key.keyId } });
    return res.status(201).json({ certificateId: certificate.id, keyId: key.keyId, signature, algorithm: 'Ed25519' });
  } catch (e) { next(e); }
});

issuerRouter.post('/verify-signature', async (req, res, next) => {
  try {
    const { certificateId, keyId } = req.body as { certificateId?: string; keyId?: string };
    if (typeof certificateId !== 'string' || !certificateId) return res.status(400).json({ error: 'certificateId is required' });
    const certificate = await certificateRepository.get(certificateId);
    if (!certificate) return res.status(404).json({ error: 'Certificate not found' });
    const signature = await signatureRepository.get(certificateId, keyId);
    if (!signature) return res.json({ status: 'UNSIGNED' });
    const key = await issuerKeyRepository.get(keyId ?? signature.keyId);
    const currentPayload = signedFields(certificate);
    const unchanged = canonicalCertificate(currentPayload).equals(canonicalCertificate(signature.signedPayload));
    const state = !unchanged ? 'SIGNATURE_INVALID' : validateIssuerTrust({ signature: signature.signature, knownIssuer: Boolean(key), publicKey: key?.publicKey, revoked: key?.status === 'REVOKED' || key?.status === 'DISABLED', record: currentPayload });
    if (state === 'SIGNATURE_VALID' && key) await ledgerRepository.add({ certificateId: certificate.id, fingerprint: certificate.sha256, issuerRef: key.issuerId, eventType: 'SIGNATURE_VERIFIED' });
    await createAuditLog({ actorId: req.user!.id, action: 'SIGNATURE_VERIFICATION', targetId: certificateId, outcome: state === 'SIGNATURE_VALID' ? 'SUCCESS' : 'FAILURE', metadata: { keyId: signature.keyId, status: state } });
    return res.json({ status: state, keyId: signature.keyId });
  } catch (e) { next(e); }
});

issuerRouter.post('/:id/revoke-certificate', authorizeRole('ISSUER','SUPER_ADMIN'), async (req, res, next) => {
  try {
    const cert = await certificateRepository.get(req.params.id as string); if (!cert) return res.status(404).json({ error: 'Certificate not found' });
    if (req.user!.role !== 'SUPER_ADMIN' && cert.issuerId !== req.user!.id) return res.status(403).json({ error: 'Only the issuing organization may revoke this certificate' });
    const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim().slice(0, 500) : '';
    const updated = await certificateRepository.setStatus(cert.id, 'REVOKED'); if (!updated) return res.status(404).json({ error: 'Certificate not found' });
    await ledgerRepository.add({ certificateId: cert.id, fingerprint: cert.sha256, issuerRef: cert.issuerId, eventType: 'CERTIFICATE_REVOKED' });
    const { supabase } = await import('../config/supabase.js');
    if (supabase) { const { error } = await supabase.from('certificate_revocations').insert({ id: randomUUID(), certificate_id: cert.id, issuer_id: cert.issuerId ?? req.user!.id, reason: reason || null, revoked_at: new Date().toISOString(), created_by: req.user!.id }); if (error) throw new Error('Certificate revoked but revocation record persistence failed; reconcile from audit and ledger'); }
    else if (process.env.NODE_ENV === 'production') throw new Error('Certificate revoked but Supabase revocation persistence is unavailable');
    await createAuditLog({ actorId: req.user!.id, action: 'CERTIFICATE_REVOKE', targetId: cert.id, outcome: 'SUCCESS', metadata: { reason: reason || undefined } }); return res.json({ certificateId: cert.id, status: 'REVOKED', reason: reason || null });
  } catch (e) { next(e); }
});

issuerRouter.post('/:id/reissue', authorizeRole('ISSUER','SUPER_ADMIN'), pdfUpload.single('file'), async (req, res, next) => {
  try {
    const previous = await certificateRepository.get(req.params.id as string); if (!previous) return res.status(404).json({ error: 'Certificate not found' });
    if (req.user!.role !== 'SUPER_ADMIN' && previous.issuerId !== req.user!.id) return res.status(403).json({ error: 'Only the issuing organization may reissue this certificate' });
    if (!req.file) return res.status(400).json({ error: 'Replacement PDF file field is required' }); validatePdfBuffer(req.file.buffer);
    const sha256 = generateFileHash(req.file.buffer); const stored = await uploadCertificate(req.file.buffer);
    const replacement = { id: randomUUID(), ownerId: previous.ownerId, issuerId: previous.issuerId ?? req.user!.id, storageKey: stored.storageKey, sha256, status: 'ACTIVE' as const, createdAt: new Date().toISOString(), metadata: { ...(previous.metadata ?? {}), previousCertificateId: previous.id } };
    await certificateRepository.create(replacement);
    await certificateRepository.setStatus(previous.id, 'REVOKED');
    await ledgerRepository.add({ certificateId: previous.id, fingerprint: previous.sha256, issuerRef: previous.issuerId, eventType: 'CERTIFICATE_REVOKED' });
    await ledgerRepository.add({ certificateId: replacement.id, fingerprint: sha256, issuerRef: replacement.issuerId, eventType: 'CERTIFICATE_REISSUED' });
    const { supabase } = await import('../config/supabase.js');
    if (supabase) { const { error } = await supabase.from('certificate_revocations').insert({ id: randomUUID(), certificate_id: previous.id, issuer_id: previous.issuerId ?? req.user!.id, reason: 'Reissued', revoked_at: new Date().toISOString(), created_by: req.user!.id }); if (error) throw new Error('Replacement issued but revocation record persistence failed; reconcile from ledger'); }
    await createAuditLog({ actorId: req.user!.id, action: 'CERTIFICATE_REISSUE', targetId: replacement.id, outcome: 'SUCCESS', metadata: { previousCertificateId: previous.id, sha256 } });
    return res.status(201).json({ id: replacement.id, previousCertificateId: previous.id, sha256, status: replacement.status, createdAt: replacement.createdAt });
  } catch (e) { next(e); }
});
