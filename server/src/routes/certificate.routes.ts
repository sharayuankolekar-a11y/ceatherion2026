import { Router } from 'express';
import { randomUUID } from 'node:crypto';
import { pdfUpload, validatePdfBuffer } from '../middleware/uploadSecurity.js';
import { authenticateUser } from '../middleware/authenticate.js';
import { authorizeCertificateOwnership, authorizeRole } from '../middleware/authorize.js';
import { getOrganizationSelection, listAuthorizedIssuerOrganizations } from '../services/authorization/issuerOrganizations.js';
import { generateFileHash, findDuplicateHash } from '../services/hashing/hash.js';
import { uploadCertificate, retrieveCertificate, deleteCertificate } from '../services/storage/storage.js';
import { certificateRepository } from '../repositories/certificates.js';
import { createAuditLog } from '../services/audit/audit.js';
import { ledgerRepository } from '../services/blockchain/ledger.js';
import { shareRepository } from '../repositories/shares.js';
import { authorizeCertificateSharing } from '../middleware/authorize.js';
import { supabase } from '../config/supabase.js';
import { certificateHashRepository } from '../repositories/certificateHashes.js';
import { persistCertificateAndHash, deleteCertificateSafely } from '../services/certificates/persistence.js';

export const certificateRouter = Router();
certificateRouter.use(authenticateUser);
certificateRouter.post('/upload', authorizeRole('STUDENT'), pdfUpload.single('file'), async (req, res, next) => {
  try { if (!req.file) return res.status(400).json({ error: 'PDF file field is required' }); validatePdfBuffer(req.file.buffer); const hash = generateFileHash(req.file.buffer); const all = await certificateRepository.list(); if (findDuplicateHash(hash, all.map(c => c.sha256))) return res.status(409).json({ error: 'A certificate with this fingerprint already exists', sha256: hash });
    const stored = await uploadCertificate(req.file.buffer); const record = { id: randomUUID(), ownerId: req.user!.id, createdBy: req.user!.id, storageKey: stored.storageKey, sha256: hash, status: 'ACTIVE' as const, createdAt: new Date().toISOString() };
    await persistCertificateAndHash(record, stored.storageKey, {
      create: value => certificateRepository.create(value),
      get: id => certificateRepository.get(id),
      recordHash: (id, sha256) => certificateHashRepository.record(id, sha256),
      deleteStorage: key => deleteCertificate(key)
    });
    try {
      await ledgerRepository.add({ certificateId: record.id, fingerprint: hash, eventType: 'CERTIFICATE_REGISTERED' });
      await createAuditLog({ actorId: req.user!.id, action: 'CERTIFICATE_UPLOAD', targetId: record.id, outcome: 'SUCCESS', metadata: { sha256: hash, storage: stored.storage } });
    } catch (error) {
      throw new Error('Certificate, storage, and hash are saved, but ledger or audit recording failed; preserve the certificate and reconcile before retrying', { cause: error });
    }
    return res.status(201).json({ id: record.id, sha256: hash, status: record.status, createdAt: record.createdAt });
  } catch (e) { next(e); }
});
certificateRouter.get('/', async (req, res, next) => { try { const rows = await certificateRepository.list(); let visible = rows.filter(c => c.ownerId === req.user!.id); if (req.user!.role === 'SUPER_ADMIN') visible = rows; else if (req.user!.role === 'ISSUER') { const organizationIds = await listAuthorizedIssuerOrganizations(req.user!.id, getOrganizationSelection(req)); visible = rows.filter(c => c.issuerId && organizationIds.includes(c.issuerId)); } res.json(visible.map(({ storageKey: _key, ...r }) => r)); } catch (e) { next(e); } });
certificateRouter.get('/:id', authorizeCertificateOwnership, async (_req, res) => { const { storageKey: _key, ...record } = res.locals.certificate; res.json(record); });
certificateRouter.get('/:id/document', authorizeCertificateOwnership, async (_req, res, next) => { try { const doc = await retrieveCertificate(res.locals.certificate.storageKey); await createAuditLog({ actorId: _req.user!.id, action: 'CERTIFICATE_DOWNLOAD', targetId: res.locals.certificate.id, outcome: 'SUCCESS' }); res.type('application/pdf').setHeader('Content-Disposition', 'attachment; filename="certificate.pdf"').send(doc); } catch (e) { next(e); } });
certificateRouter.post('/:id/shares', authorizeCertificateOwnership, authorizeRole('STUDENT'), async (req, res, next) => {
  try {
    const { recruiterId, expiresAt } = req.body as { recruiterId?: string; expiresAt?: string };
    const expiry = typeof expiresAt === 'string' ? Date.parse(expiresAt) : NaN;
    if (!recruiterId || !/^[0-9a-f-]{36}$/i.test(recruiterId) || !Number.isFinite(expiry) || expiry <= Date.now() || expiry > Date.now() + 90 * 86400_000) return res.status(400).json({ error: 'recruiterId and expiresAt (within 90 days) are required' });
    if (!supabase) return res.status(503).json({ error: 'Recruiter account validation requires Supabase Auth' });
    const { data: profile, error } = await supabase.from('profiles').select('role').eq('id', recruiterId).maybeSingle();
    if (error) throw new Error('Recruiter account lookup failed');
    if (profile?.role !== 'RECRUITER') return res.status(400).json({ error: 'Sharing target must have the RECRUITER role' });
    const row = await shareRepository.grant({ certificateId: res.locals.certificate.id, ownerId: req.user!.id, recruiterId, expiresAt: new Date(expiry).toISOString() });
    await createAuditLog({ actorId: req.user!.id, action: 'CERTIFICATE_SHARE_GRANT', targetId: row.id, outcome: 'SUCCESS', metadata: { certificateId: row.certificateId, recruiterId, expiresAt: row.expiresAt } });
    return res.status(201).json({ id: row.id, certificateId: row.certificateId, recruiterId: row.recruiterId, expiresAt: row.expiresAt });
  } catch (e) { next(e); }
});
certificateRouter.get('/:id/shares', authorizeCertificateOwnership, authorizeRole('STUDENT'), async (req, res, next) => { try { res.json(await shareRepository.listOwned(res.locals.certificate.id, req.user!.id)); } catch (e) { next(e); } });
certificateRouter.delete('/:id/shares/:shareId', authorizeCertificateOwnership, authorizeRole('STUDENT'), async (req, res, next) => { try { const revoked = await shareRepository.revoke(req.params.shareId as string, req.user!.id); if (!revoked) return res.status(404).json({ error: 'Share not found or already revoked' }); await createAuditLog({ actorId: req.user!.id, action: 'CERTIFICATE_SHARE_REVOKE', targetId: req.params.shareId as string, outcome: 'SUCCESS', metadata: { certificateId: res.locals.certificate.id } }); return res.status(204).end(); } catch (e) { next(e); } });
certificateRouter.get('/:id/shared-document', authorizeCertificateSharing, async (req, res, next) => { try { const doc = await retrieveCertificate(res.locals.certificate.storageKey); await createAuditLog({ actorId: req.user!.id, action: 'CERTIFICATE_SHARED_ACCESS', targetId: res.locals.certificate.id, outcome: 'SUCCESS' }); res.type('application/pdf').setHeader('Content-Disposition', 'attachment; filename="certificate.pdf"').send(doc); } catch (e) { next(e); } });
certificateRouter.delete('/:id', authorizeCertificateOwnership, async (req, res, next) => { try { const c = res.locals.certificate; await deleteCertificateSafely(c.id, c.storageKey, { deleteRecord: id => certificateRepository.remove(id), deleteStorage: key => deleteCertificate(key) }); await createAuditLog({ actorId: req.user!.id, action: 'CERTIFICATE_DELETE', targetId: c.id, outcome: 'SUCCESS' }); res.status(204).end(); } catch (e) { next(e); } });
