import { Router } from 'express';
import { authenticateUser } from '../middleware/authenticate.js';
import { authorizeRole } from '../middleware/authorize.js';
import { ledgerRepository } from '../services/blockchain/ledger.js';
import { certificateRepository } from '../repositories/certificates.js';
import { createAuditLog } from '../services/audit/audit.js';
import { env } from '../config/env.js';
import { shareRepository } from '../repositories/shares.js';
import { getOrganizationSelection, resolveIssuerAuthorization } from '../services/authorization/issuerOrganizations.js';

export const blockchainRouter = Router(); blockchainRouter.use(authenticateUser);
blockchainRouter.get('/chain', authorizeRole('ISSUER','SUPER_ADMIN'), async (_req, res, next) => {
  try {
    const blocks = await ledgerRepository.getChain();
    const organizationId = _req.user!.role === 'ISSUER' ? (await resolveIssuerAuthorization(_req.user!.id, 'READ', getOrganizationSelection(_req))).organization.id : undefined;
    const visible = organizationId ? blocks.filter(b => b.issuerRef === organizationId) : blocks;
    res.json({ mode: env.LEDGER_MODE, persistence: env.LEDGER_MODE === 'supabase' ? 'supabase-configured-not-live-validated' : 'local-development-file', blocks: visible });
  }
  catch (e) { next(e); }
});
blockchainRouter.get('/verify', authorizeRole('ISSUER','SUPER_ADMIN'), async (req, res, next) => {
  try { if (req.user!.role === 'ISSUER') await resolveIssuerAuthorization(req.user!.id, 'READ', getOrganizationSelection(req)); const result = await ledgerRepository.verify(); await createAuditLog({ actorId: req.user!.id, action: 'LEDGER_VERIFY', outcome: result.valid ? 'SUCCESS' : 'FAILURE', metadata: { errors: result.errors, checkedBlocks: result.checkedBlocks } }); res.json(result); }
  catch (e) { next(e); }
});
blockchainRouter.get('/certificate/:id/history', authorizeRole('ISSUER','RECRUITER','SUPER_ADMIN'), async (req, res, next) => {
  try {
    const certificateId = req.params.id as string; const certificate = await certificateRepository.get(certificateId);
    if (!certificate) return res.status(404).json({ error: 'Certificate not found' });
    if (req.user!.role === 'ISSUER') {
      const authorized = await resolveIssuerAuthorization(req.user!.id, 'READ', getOrganizationSelection(req));
      if (certificate.issuerId !== authorized.organization.id) return res.status(403).json({ error: 'Certificate belongs to another issuer organization' });
    }
    if (req.user!.role === 'RECRUITER' && !await shareRepository.getActive(certificateId, req.user!.id)) return res.status(403).json({ error: 'Certificate has not been shared or its share has expired or been revoked' });
    return res.json(await ledgerRepository.history(certificateId));
  } catch (e) { next(e); }
});
