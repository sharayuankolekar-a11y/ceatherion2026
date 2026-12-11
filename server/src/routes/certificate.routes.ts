import { Router } from 'express';
import { randomUUID } from 'node:crypto';
import { pdfUpload, validatePdfBuffer } from '../middleware/uploadSecurity.js';
import { authenticateUser } from '../middleware/authenticate.js';
import { authorizeCertificateOwnership, authorizeCertificateSharing, authorizeRole } from '../middleware/authorize.js';
import { getOrganizationSelection, listAuthorizedIssuerOrganizations } from '../services/authorization/issuerOrganizations.js';
import { generateFileHash, findDuplicateHash } from '../services/hashing/hash.js';
import { uploadCertificate, retrieveCertificate, deleteCertificate } from '../services/storage/storage.js';
import { certificateRepository } from '../repositories/certificates.js';
import { createAuditLog } from '../services/audit/audit.js';
import { ledgerRepository } from '../services/blockchain/ledger.js';
import { shareRepository, type CertificateShare, type SharePrivacySettings } from '../repositories/shares.js';
import { verificationRecordRepository } from '../repositories/verificationRecords.js';
import { documentContentIndex } from '../repositories/documentContent.js';
import { runCompleteCertificateVerification, type CompleteVerificationReport } from '../services/verification/verifyCertificate.js';
import { redactVerificationReportForShare } from '../services/verification/redactReport.js';
import { supabase } from '../config/supabase.js';

export const certificateRouter = Router();
certificateRouter.use(authenticateUser);

certificateRouter.post('/upload', authorizeRole('STUDENT'), pdfUpload.single('file'), async (req, res, next) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'PDF file field is required' });
    validatePdfBuffer(req.file.buffer);
    const hash = generateFileHash(req.file.buffer);
    const all = await certificateRepository.list();
    if (findDuplicateHash(hash, all.map(c => c.sha256))) {
      return res.status(409).json({ error: 'A certificate with this fingerprint already exists', sha256: hash });
    }

    const stored = await uploadCertificate(req.file.buffer);
    const title = typeof req.body?.title === 'string' ? req.body.title.trim().slice(0, 140) : undefined;
    const documentType = typeof req.body?.documentType === 'string' ? req.body.documentType.trim().slice(0, 40) : 'Coursera';

    const record = {
      id: randomUUID(),
      ownerId: req.user!.id,
      createdBy: req.user!.id,
      storageKey: stored.storageKey,
      sha256: hash,
      status: 'ACTIVE' as const,
      createdAt: new Date().toISOString(),
      metadata: {
        fileName: req.file.originalname.slice(0, 180),
        fileSizeBytes: req.file.size,
        documentType,
        ...(title ? { title } : {}),
      },
    };

    await certificateRepository.create(record);
    await ledgerRepository.add({ certificateId: record.id, fingerprint: hash, eventType: 'CERTIFICATE_REGISTERED' });

    const verificationReport = await runCompleteCertificateVerification(record.id, req.file.buffer, {
      certificate: record,
      ledgerValid: true,
      duplicateContentIndex: documentContentIndex,
    });

    await verificationRecordRepository.record({
      certificateId: record.id,
      actorId: req.user!.id,
      result: verificationReport as unknown as Record<string, unknown>,
    });

    await createAuditLog({
      actorId: req.user!.id,
      action: 'CERTIFICATE_UPLOAD',
      targetId: record.id,
      outcome: 'SUCCESS',
      metadata: { sha256: hash, storage: stored.storage, finalStatus: verificationReport.finalStatus },
    });

    return res.status(201).json({
      id: record.id,
      sha256: hash,
      status: record.status,
      createdAt: record.createdAt,
      metadata: record.metadata,
      verificationReport,
    });
  } catch (e) {
    next(e);
  }
});

certificateRouter.get('/', async (req, res, next) => {
  try {
    const rows = await certificateRepository.list();
    let visible = rows.filter(c => c.ownerId === req.user!.id);

    let recruiterSharesByCert = new Map<string, CertificateShare>();
    if (req.user!.role === 'SUPER_ADMIN') {
      visible = rows;
    } else if (req.user!.role === 'ISSUER') {
      const organizationIds = await listAuthorizedIssuerOrganizations(req.user!.id, getOrganizationSelection(req));
      visible = rows.filter(c => c.issuerId && organizationIds.includes(c.issuerId));
    } else if (req.user!.role === 'RECRUITER') {
      const shares = await shareRepository.listActiveForRecruiter(req.user!.id);
      recruiterSharesByCert = new Map(shares.map(s => [s.certificateId, s]));
      visible = rows.filter(c => recruiterSharesByCert.has(c.id));
    }

    const enriched = await Promise.all(
      visible.map(async ({ storageKey: _key, ...r }) => {
        const latest = await verificationRecordRepository.getLatestByCertificate(r.id).catch(() => undefined);
        const share = recruiterSharesByCert.get(r.id);
        const rawReport = latest?.result as CompleteVerificationReport | undefined;
        const redactedReport =
          rawReport && req.user!.role === 'RECRUITER'
            ? redactVerificationReportForShare(rawReport, share?.privacySettings)
            : rawReport ?? null;
        return {
          ...r,
          latestVerification: redactedReport,
          ...(share ? { shareInfo: { shareId: share.id, createdAt: share.createdAt, expiresAt: share.expiresAt, privacySettings: share.privacySettings } } : {}),
        };
      })
    );

    res.json(enriched);
  } catch (e) {
    next(e);
  }
});

certificateRouter.get('/:id', authorizeCertificateOwnership, async (_req, res) => {
  const { storageKey: _key, ...record } = res.locals.certificate;
  res.json(record);
});

certificateRouter.get('/:id/document', authorizeCertificateOwnership, async (_req, res, next) => {
  try {
    const doc = await retrieveCertificate(res.locals.certificate.storageKey);
    await createAuditLog({ actorId: _req.user!.id, action: 'CERTIFICATE_DOWNLOAD', targetId: res.locals.certificate.id, outcome: 'SUCCESS' });
    res.type('application/pdf').setHeader('Content-Disposition', 'attachment; filename="certificate.pdf"').send(doc);
  } catch (e) {
    next(e);
  }
});

certificateRouter.post('/:id/shares', authorizeCertificateOwnership, authorizeRole('STUDENT'), async (req, res, next) => {
  try {
    const { recruiterId, recruiterEmail, expiresAt, privacySettings } = req.body as {
      recruiterId?: string;
      recruiterEmail?: string;
      expiresAt?: string;
      privacySettings?: SharePrivacySettings;
    };
    const expiry = typeof expiresAt === 'string' ? Date.parse(expiresAt) : NaN;
    if (!Number.isFinite(expiry) || expiry <= Date.now() || expiry > Date.now() + 90 * 86400_000) {
      return res.status(400).json({ error: 'Valid expiresAt (within 90 days) is required' });
    }
    if (!supabase) return res.status(503).json({ error: 'Recruiter account validation requires Supabase Auth' });

    let resolvedRecruiterId = recruiterId?.trim();
    if (!resolvedRecruiterId && recruiterEmail) {
      const targetEmail = recruiterEmail.trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(targetEmail)) {
        return res.status(400).json({ error: 'Invalid recruiter email address' });
      }
      const { data: usersData, error: usersErr } = await supabase.auth.admin.listUsers({ page: 1, perPage: 200 });
      if (usersErr) throw new Error('Recruiter account lookup failed');
      const matchedUser = usersData.users.find(u => u.email?.toLowerCase() === targetEmail);
      resolvedRecruiterId = matchedUser?.id;
    }

    if (!resolvedRecruiterId || !/^[0-9a-f-]{36}$/i.test(resolvedRecruiterId)) {
      return res.status(400).json({ error: 'A valid recruiterId or registered recruiterEmail is required' });
    }

    const { data: profile, error } = await supabase.from('profiles').select('role').eq('id', resolvedRecruiterId).maybeSingle();
    if (error) throw new Error('Recruiter account lookup failed');
    if (profile?.role !== 'RECRUITER') return res.status(400).json({ error: 'Sharing target must have the RECRUITER role' });

    const row = await shareRepository.grant({
      certificateId: res.locals.certificate.id,
      ownerId: req.user!.id,
      recruiterId: resolvedRecruiterId,
      expiresAt: new Date(expiry).toISOString(),
      ...(privacySettings ? { privacySettings } : {}),
    });
    await createAuditLog({
      actorId: req.user!.id,
      action: 'CERTIFICATE_SHARE_GRANT',
      targetId: row.id,
      outcome: 'SUCCESS',
      metadata: { certificateId: row.certificateId, recruiterId: resolvedRecruiterId, expiresAt: row.expiresAt },
    });
    return res.status(201).json({
      id: row.id,
      certificateId: row.certificateId,
      recruiterId: row.recruiterId,
      expiresAt: row.expiresAt,
      privacySettings: row.privacySettings,
    });
  } catch (e) {
    next(e);
  }
});

certificateRouter.get('/:id/shares', authorizeCertificateOwnership, authorizeRole('STUDENT'), async (req, res, next) => {
  try {
    res.json(await shareRepository.listOwned(res.locals.certificate.id, req.user!.id));
  } catch (e) {
    next(e);
  }
});

certificateRouter.delete('/:id/shares/:shareId', authorizeCertificateOwnership, authorizeRole('STUDENT'), async (req, res, next) => {
  try {
    const revoked = await shareRepository.revoke(req.params.shareId as string, req.user!.id);
    if (!revoked) return res.status(404).json({ error: 'Share not found or already revoked' });
    await createAuditLog({
      actorId: req.user!.id,
      action: 'CERTIFICATE_SHARE_REVOKE',
      targetId: req.params.shareId as string,
      outcome: 'SUCCESS',
      metadata: { certificateId: res.locals.certificate.id },
    });
    return res.status(204).end();
  } catch (e) {
    next(e);
  }
});

certificateRouter.get('/:id/shared-document', authorizeCertificateSharing, async (req, res, next) => {
  try {
    const doc = await retrieveCertificate(res.locals.certificate.storageKey);
    await createAuditLog({ actorId: req.user!.id, action: 'CERTIFICATE_SHARED_ACCESS', targetId: res.locals.certificate.id, outcome: 'SUCCESS' });
    res.type('application/pdf').setHeader('Content-Disposition', 'inline; filename="certificate.pdf"').send(doc);
  } catch (e) {
    next(e);
  }
});

certificateRouter.delete('/:id', authorizeCertificateOwnership, async (req, res, next) => {
  try {
    const c = res.locals.certificate;
    await deleteCertificate(c.storageKey);
    await certificateRepository.remove(c.id);
    await createAuditLog({ actorId: req.user!.id, action: 'CERTIFICATE_DELETE', targetId: c.id, outcome: 'SUCCESS' });
    res.status(204).end();
  } catch (e) {
    next(e);
  }
});
