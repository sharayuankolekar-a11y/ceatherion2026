import { Router } from 'express';
import { createHash, createPublicKey } from 'node:crypto';
import { authenticateUser } from '../middleware/authenticate.js';
import { canonicalCertificate, validateIssuerTrust, verifyKeyRegistrationProof } from '../services/signatures/ed25519.js';
import { privateKeyProvider, issuerSigningProvider } from '../services/signatures/keyVault.js';
import { issuerKeyRepository } from '../repositories/issuerKeys.js';
import { signatureRepository } from '../repositories/signatures.js';
import { certificateRepository } from '../repositories/certificates.js';
import { createAuditLog, getAuditLogs } from '../services/audit/audit.js';
import { ledgerRepository } from '../services/blockchain/ledger.js';
import { pdfUpload, validatePdfBuffer } from '../middleware/uploadSecurity.js';
import { deleteCertificate, uploadCertificate } from '../services/storage/storage.js';
import { generateFileHash } from '../services/hashing/hash.js';
import { randomUUID } from 'node:crypto';
import { getOrganizationSelection, resolveIssuerAuthorization } from '../services/authorization/issuerOrganizations.js';
import { authorizeIssuerProfile, certificateAccessAllowed } from '../middleware/authorize.js';
import { certificateHashRepository } from '../repositories/certificateHashes.js';
import { persistCertificateAndHash, removeUnanchoredCertificate } from '../services/certificates/persistence.js';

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

issuerRouter.post('/register-key', authorizeIssuerProfile, async (req, res, next) => {
  try {
    const authorization = await resolveIssuerAuthorization(req.user!.id, 'REGISTER_KEY', getOrganizationSelection(req));
    const { keyId, publicKey, proof } = req.body as { keyId?: string; publicKey?: string; proof?: string };
    if (typeof keyId !== 'string' || !/^[a-zA-Z0-9_-]{1,100}$/.test(keyId)) return res.status(400).json({ error: 'A safe keyId is required' });
    if (!validPublicKey(publicKey)) return res.status(400).json({ error: 'A valid Ed25519 PEM publicKey is required' });
    if (!verifyKeyRegistrationProof(keyId, authorization.organization.id, publicKey, proof ?? '')) return res.status(400).json({ error: 'Public key proof of possession is invalid for this organization' });
    if (process.env.NODE_ENV !== 'production') await requireLocalPrivateKeyMatch(keyId, publicKey);
    const result = await issuerKeyRepository.register({ keyId, issuerId: authorization.organization.id, publicKey, createdBy: req.user!.id });
    await createAuditLog({ actorId: req.user!.id, action: 'ISSUER_KEY_REGISTER', targetId: keyId, outcome: 'SUCCESS', metadata: { issuerOrganizationId: authorization.organization.id } });
    return res.status(201).json({ keyId: result.keyId, status: result.status, createdAt: result.createdAt });
  } catch (e) { next(e); }
});

issuerRouter.post('/rotate-key', authorizeIssuerProfile, async (req, res, next) => {
  try {
    const authorization = await resolveIssuerAuthorization(req.user!.id, 'ROTATE_KEY', getOrganizationSelection(req));
    const { keyId, publicKey, proof } = req.body as { keyId?: string; publicKey?: string; proof?: string };
    if (typeof keyId !== 'string' || !/^[a-zA-Z0-9_-]{1,100}$/.test(keyId)) return res.status(400).json({ error: 'A safe keyId is required' });
    if (!validPublicKey(publicKey)) return res.status(400).json({ error: 'A valid Ed25519 PEM publicKey is required' });
    if (!verifyKeyRegistrationProof(keyId, authorization.organization.id, publicKey, proof ?? '')) return res.status(400).json({ error: 'Public key proof of possession is invalid for this organization' });
    if (process.env.NODE_ENV !== 'production') await requireLocalPrivateKeyMatch(keyId, publicKey);
    const result = await issuerKeyRepository.rotate(authorization.organization.id, { keyId, publicKey, createdBy: req.user!.id });
    await createAuditLog({ actorId: req.user!.id, action: 'ISSUER_KEY_ROTATE', targetId: keyId, outcome: 'SUCCESS', metadata: { issuerOrganizationId: authorization.organization.id } });
    return res.status(201).json({ keyId: result.keyId, status: result.status, createdAt: result.createdAt });
  } catch (e) { next(e); }
});

issuerRouter.post('/keys/:keyId/revoke', authorizeIssuerProfile, async (req, res, next) => {
  try {
    const key = await issuerKeyRepository.get(req.params.keyId as string);
    if (!key) return res.status(404).json({ error: 'Issuer key not found' });
    const authorization = await resolveIssuerAuthorization(req.user!.id, 'REVOKE_KEY', getOrganizationSelection(req));
    if (key.issuerId !== authorization.organization.id) return res.status(403).json({ error: 'Cannot revoke a key belonging to another organization' });
    const revoked = await issuerKeyRepository.revoke(key.keyId, authorization.organization.id);
    if (!revoked) return res.status(409).json({ error: 'Issuer key is not active' });
    await createAuditLog({ actorId: req.user!.id, action: 'ISSUER_KEY_REVOKE', targetId: key.keyId, outcome: 'SUCCESS', metadata: { issuerOrganizationId: authorization.organization.id } });
    return res.json({ keyId: key.keyId, status: 'REVOKED' });
  } catch (e) { next(e); }
});

issuerRouter.post('/:id/sign', authorizeIssuerProfile, async (req, res, next) => {
  try {
    const storedCertificate = await certificateRepository.get(req.params.id as string);
    if (!storedCertificate) return res.status(404).json({ error: 'Certificate not found' });
    const authorization = await resolveIssuerAuthorization(req.user!.id, 'SIGN', getOrganizationSelection(req));
    if (storedCertificate.issuerId && storedCertificate.issuerId !== authorization.organization.id) return res.status(403).json({ error: 'Certificate is issued by another organization' });
    const certificate = storedCertificate.issuerId ? storedCertificate : await certificateRepository.assignIssuer(storedCertificate.id, authorization.organization.id, req.user!.id);
    if (!certificate) return res.status(409).json({ error: 'Certificate issuer assignment conflicted with another issuer' });
    const key = await issuerKeyRepository.getActiveForIssuer(authorization.organization.id);
    if (!key) return res.status(409).json({ error: 'No active issuer signing key is registered' });
    const payload = signedFields(certificate);
    const signature = await issuerSigningProvider.sign(key.keyId, canonicalCertificate(payload));
    await signatureRepository.save({ certificateId: certificate.id, keyId: key.keyId, signature, signedPayload: payload, signedPayloadHash: createHash('sha256').update(canonicalCertificate(payload)).digest('hex'), signedAt: new Date().toISOString() });
    await createAuditLog({ actorId: req.user!.id, action: 'CERTIFICATE_SIGN', targetId: certificate.id, outcome: 'SUCCESS', metadata: { keyId: key.keyId, issuerOrganizationId: authorization.organization.id } });
    return res.status(201).json({ certificateId: certificate.id, keyId: key.keyId, signature, algorithm: 'Ed25519' });
  } catch (e) { next(e); }
});

issuerRouter.post('/verify-signature', async (req, res, next) => {
  try {
    const { certificateId, keyId } = req.body as { certificateId?: string; keyId?: string };
    if (typeof certificateId !== 'string' || !certificateId) return res.status(400).json({ error: 'certificateId is required' });
    const certificate = await certificateRepository.get(certificateId);
    if (!certificate) return res.status(404).json({ error: 'Certificate not found' });
    if (!req.user || !await certificateAccessAllowed(req, req.user, certificate)) return res.status(403).json({ error: 'Certificate access denied' });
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

issuerRouter.post('/:id/revoke-certificate', authorizeIssuerProfile, async (req, res, next) => {
  try {
    const cert = await certificateRepository.get(req.params.id as string); if (!cert) return res.status(404).json({ error: 'Certificate not found' });
    const authorization = await resolveIssuerAuthorization(req.user!.id, 'REVOKE_CERTIFICATE', getOrganizationSelection(req));
    if (!cert.issuerId || cert.issuerId !== authorization.organization.id) return res.status(403).json({ error: 'Certificate is not owned by the selected issuer organization' });
    if (cert.status === 'REVOKED') return res.status(409).json({ error: 'Certificate is already revoked' });
    const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim().slice(0, 500) : '';
    let updated: boolean;
    try { updated = await certificateRepository.setStatus(cert.id, 'REVOKED', 'ACTIVE'); }
    catch (error) { throw new Error('Certificate revocation status outcome is unknown; preserve records and verify status before retrying', { cause: error }); }
    if (!updated) return res.status(409).json({ error: 'Certificate status changed; reload before revoking' });
    try {
      await ledgerRepository.add({ certificateId: cert.id, fingerprint: cert.sha256, issuerRef: cert.issuerId, eventType: 'CERTIFICATE_REVOKED' });
      const { supabase } = await import('../config/supabase.js');
      if (supabase) { const { error } = await supabase.from('certificate_revocations').insert({ id: randomUUID(), certificate_id: cert.id, issuer_id: authorization.organization.id, reason: reason || null, revoked_at: new Date().toISOString(), created_by: req.user!.id }); if (error) throw new Error('Revocation record persistence failed'); }
      else if (process.env.NODE_ENV === 'production') throw new Error('Supabase revocation persistence is unavailable');
      await createAuditLog({ actorId: req.user!.id, action: 'CERTIFICATE_REVOKE', targetId: cert.id, outcome: 'SUCCESS', metadata: { issuerOrganizationId: authorization.organization.id, reason: reason || undefined } });
    } catch (error) {
      throw new Error('Certificate status is REVOKED, but a later ledger, revocation, or audit write failed; preserve all records and reconcile before retrying', { cause: error });
    }
    return res.json({ certificateId: cert.id, status: 'REVOKED', reason: reason || null });
  } catch (e) { next(e); }
});

issuerRouter.post('/:id/reissue', authorizeIssuerProfile, pdfUpload.single('file'), async (req, res, next) => {
  try {
    const previous = await certificateRepository.get(req.params.id as string); if (!previous) return res.status(404).json({ error: 'Certificate not found' });
    const authorization = await resolveIssuerAuthorization(req.user!.id, 'REISSUE', getOrganizationSelection(req));
    if (!previous.issuerId || previous.issuerId !== authorization.organization.id) return res.status(403).json({ error: 'Certificate is not owned by the selected issuer organization' });
    if (previous.status !== 'ACTIVE') return res.status(409).json({ error: 'Only an ACTIVE certificate can be reissued' });
    if (!req.file) return res.status(400).json({ error: 'Replacement PDF file field is required' }); validatePdfBuffer(req.file.buffer);
    const sha256 = generateFileHash(req.file.buffer); const stored = await uploadCertificate(req.file.buffer);
    const replacement = { id: randomUUID(), ownerId: previous.ownerId, issuerId: authorization.organization.id, createdBy: req.user!.id, storageKey: stored.storageKey, sha256, status: 'ACTIVE' as const, createdAt: new Date().toISOString(), metadata: { ...(previous.metadata ?? {}), previousCertificateId: previous.id } };
    await persistCertificateAndHash(replacement, stored.storageKey, {
      create: value => certificateRepository.create(value),
      get: id => certificateRepository.get(id),
      recordHash: (id, digest) => certificateHashRepository.record(id, digest),
      deleteStorage: key => deleteCertificate(key)
    }, false);
    let revoked: boolean;
    try { revoked = await certificateRepository.setStatus(previous.id, 'REVOKED', 'ACTIVE'); }
    catch (error) { throw new Error('Reissue status outcome is unknown; both certificate records and storage were preserved for reconciliation', { cause: error }); }
    if (!revoked) {
      await removeUnanchoredCertificate(replacement.id, stored.storageKey, {
        deleteRecord: id => certificateRepository.remove(id),
        deleteStorage: key => deleteCertificate(key)
      });
      return res.status(409).json({ error: 'Certificate status changed during reissue; replacement was removed' });
    }
    try {
      await certificateHashRepository.record(replacement.id, sha256);
      await ledgerRepository.add({ certificateId: previous.id, fingerprint: previous.sha256, issuerRef: previous.issuerId, eventType: 'CERTIFICATE_REVOKED' });
      await ledgerRepository.add({ certificateId: replacement.id, fingerprint: sha256, issuerRef: replacement.issuerId, eventType: 'CERTIFICATE_REISSUED' });
      const { supabase } = await import('../config/supabase.js');
      if (supabase) { const { error } = await supabase.from('certificate_revocations').insert({ id: randomUUID(), certificate_id: previous.id, issuer_id: authorization.organization.id, reason: 'Reissued', revoked_at: new Date().toISOString(), created_by: req.user!.id }); if (error) throw new Error('Revocation record persistence failed'); }
      await createAuditLog({ actorId: req.user!.id, action: 'CERTIFICATE_REISSUE', targetId: replacement.id, outcome: 'SUCCESS', metadata: { issuerOrganizationId: authorization.organization.id, previousCertificateId: previous.id, sha256 } });
    } catch (error) {
      throw new Error('Previous certificate is REVOKED and replacement is saved, but a later hash, ledger, revocation, or audit write failed; preserve both certificates and reconcile before retrying', { cause: error });
    }
    return res.status(201).json({ id: replacement.id, previousCertificateId: previous.id, sha256, status: replacement.status, createdAt: replacement.createdAt });
  } catch (e) { next(e); }
});

issuerRouter.get('/organization', authorizeIssuerProfile, async (req, res, next) => {
  try {
    const authorization = await resolveIssuerAuthorization(req.user!.id, 'READ', getOrganizationSelection(req));
    const activeKey = await issuerKeyRepository.getActiveForIssuer(authorization.organization.id);
    const keyFingerprint = activeKey
      ? createHash('sha256').update(activeKey.publicKey).digest('hex').slice(0, 32)
      : '';
    return res.json({
      organizationId: authorization.organization.id,
      name: authorization.organization.id,
      domain: '',
      registrationNumber: authorization.organization.id,
      approvalStatus:
        authorization.organization.approvalStatus === 'APPROVED'
          ? 'APPROVED_TRUSTED_ISSUER'
          : 'PENDING_SUPER_ADMIN_APPROVAL',
      keyAlgorithm: 'Ed25519',
      publicKeyPem: activeKey?.publicKey ?? '',
      keyFingerprint,
      keyRegisteredAt: activeKey?.createdAt ?? '',
    });
  } catch (e) { next(e); }
});

issuerRouter.get('/certificates', authorizeIssuerProfile, async (req, res, next) => {
  try {
    const authorization = await resolveIssuerAuthorization(req.user!.id, 'READ', getOrganizationSelection(req));
    const all = await certificateRepository.list();
    const visible = all
      .filter(c => c.issuerId === authorization.organization.id)
      .map(({ storageKey: _key, ...rest }) => rest);
    return res.json(visible);
  } catch (e) { next(e); }
});

issuerRouter.get('/audit', authorizeIssuerProfile, async (req, res, next) => {
  try {
    const authorization = await resolveIssuerAuthorization(req.user!.id, 'READ', getOrganizationSelection(req));
    const logs = await getAuditLogs(100);
    const visible = logs.filter(
      log => log.actorId === req.user!.id || log.metadata?.issuerOrganizationId === authorization.organization.id
    );
    return res.json(visible);
  } catch (e) { next(e); }
});
