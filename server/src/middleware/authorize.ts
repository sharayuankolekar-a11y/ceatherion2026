import type { Request, Response, NextFunction } from 'express';
import type { Role } from '../types/index.js';
import { certificateRepository } from '../repositories/certificates.js';
import { shareRepository } from '../repositories/shares.js';
import { getOrganizationSelection, resolveIssuerAuthorization } from '../services/authorization/issuerOrganizations.js';

export async function certificateAccessAllowed(req: Request, user: NonNullable<Request['user']>, certificate: import('../types/index.js').Certificate) {
  if (user.role === 'SUPER_ADMIN') return true;
  if (user.role === 'STUDENT' && certificate.ownerId === user.id) return true;
  if (user.role === 'ISSUER') {
    const authorized = await resolveIssuerAuthorization(user.id, 'READ', getOrganizationSelection(req));
    return certificate.issuerId === authorized.organization.id;
  }
  if (user.role === 'RECRUITER') return Boolean(await shareRepository.getActive(certificate.id, user.id));
  return false;
}

export const authorizeRole = (...allowed: Role[]) => (req: Request, res: Response, next: NextFunction) => req.user && allowed.includes(req.user.role) ? next() : res.status(req.user ? 403 : 401).json({ error: 'Insufficient permissions' });
export const authorizeIssuerProfile = authorizeRole('ISSUER', 'SUPER_ADMIN');
const routeId = (req: Request) => typeof req.params.id === 'string' ? req.params.id : '';
export async function authorizeCertificateOwnership(req: Request, res: Response, next: NextFunction) {
  try { const record = await certificateRepository.get(routeId(req)); if (!record) return res.status(404).json({ error: 'Certificate not found' }); if (!req.user || !await certificateAccessAllowed(req, req.user, record)) return res.status(403).json({ error: 'Certificate access denied' }); res.locals.certificate = record; next(); }
  catch (e) { next(e); }
}
export async function authorizeCertificateSharing(req: Request, res: Response, next: NextFunction) {
  try { const record = await certificateRepository.get(routeId(req)); if (!record) return res.status(404).json({ error: 'Certificate not found' });
    if (req.user && await certificateAccessAllowed(req, req.user, record)) { res.locals.certificate = record; return next(); }
    return res.status(403).json({ error: 'Certificate has not been shared with this user' });
  } catch (e) { next(e); }
}
