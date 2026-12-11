import type { Request, Response, NextFunction } from 'express';
import type { Role } from '../types/index.js';
import { certificateRepository } from '../repositories/certificates.js';
import { shareRepository } from '../repositories/shares.js';

export const authorizeRole = (...allowed: Role[]) => (req: Request, res: Response, next: NextFunction) => req.user && allowed.includes(req.user.role) ? next() : res.status(req.user ? 403 : 401).json({ error: 'Insufficient permissions' });
const routeId = (req: Request) => typeof req.params.id === 'string' ? req.params.id : '';
export async function authorizeCertificateOwnership(req: Request, res: Response, next: NextFunction) {
  try { const record = await certificateRepository.get(routeId(req)); if (!record) return res.status(404).json({ error: 'Certificate not found' }); if (req.user?.role !== 'SUPER_ADMIN' && record.ownerId !== req.user?.id && !(req.user?.role === 'ISSUER' && record.issuerId === req.user.id)) return res.status(403).json({ error: 'Certificate access denied' }); res.locals.certificate = record; next(); }
  catch (e) { next(e); }
}
export async function authorizeCertificateSharing(req: Request, res: Response, next: NextFunction) {
  try { const record = await certificateRepository.get(routeId(req)); if (!record) return res.status(404).json({ error: 'Certificate not found' });
    if (req.user?.role === 'SUPER_ADMIN' || req.user?.role === 'ISSUER' && record.issuerId === req.user.id || req.user?.role === 'STUDENT' && record.ownerId === req.user.id) { res.locals.certificate = record; return next(); }
    if (req.user?.role === 'RECRUITER' && await supabaseShares(req.user.id, record.id)) { res.locals.certificate = record; return next(); }
    return res.status(403).json({ error: 'Certificate has not been shared with this user' });
  } catch (e) { next(e); }
}
async function supabaseShares(recruiterId: string, certificateId: string) {
  return Boolean(await shareRepository.getActive(certificateId, recruiterId));
}
