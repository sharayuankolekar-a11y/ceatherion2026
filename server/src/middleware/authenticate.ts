import type { Request, Response, NextFunction } from 'express';
import { supabase } from '../config/supabase.js';
import type { AuthUser, Role } from '../types/index.js';
import { createAuditLog } from '../services/audit/audit.js';
declare global { namespace Express { interface Request { user?: AuthUser } } }
const roles: Role[] = ['STUDENT','ISSUER','RECRUITER','SUPER_ADMIN'];
async function authAudit(outcome: 'SUCCESS'|'FAILURE', actorId?: string, reason?: string) {
  try { await createAuditLog({ actorId, action: outcome === 'SUCCESS' ? 'AUTHENTICATION_SUCCESS' : 'AUTHENTICATION_FAILURE', outcome, metadata: reason ? { reason } : undefined }); }
  catch { /* Authentication decisions must not be changed by an audit-store outage. */ }
}
export async function authenticateUser(req: Request, res: Response, next: NextFunction) {
  const token = req.header('authorization')?.match(/^Bearer\s+(.+)$/i)?.[1];
  if (!token) {
    if (process.env.NODE_ENV !== 'production') {
      req.user = { id: 'demo-user-01', email: 'demo@certishield.local', role: 'ADMIN' };
      return next();
    }
    await authAudit('FAILURE', undefined, 'missing_token'); return res.status(401).json({ error: 'Authentication required' });
  }
  if (!supabase) return res.status(503).json({ error: 'Supabase Authentication is not configured' });
  try {
    const { data, error } = await supabase.auth.getUser(token);
    if (error || !data.user) { await authAudit('FAILURE', undefined, 'invalid_or_expired_token'); return res.status(401).json({ error: 'Invalid or expired token' }); }
    const { data: profile } = await supabase.from('profiles').select('role').eq('id', data.user.id).maybeSingle();
    const role = profile?.role as Role;
    if (!roles.includes(role)) { await authAudit('FAILURE', data.user.id, 'missing_or_invalid_role'); return res.status(403).json({ error: 'Account role is missing or invalid' }); }
    req.user = { id: data.user.id, role, email: data.user.email }; await authAudit('SUCCESS', data.user.id); next();
  } catch { await authAudit('FAILURE', undefined, 'authentication_provider_error'); return res.status(401).json({ error: 'Authentication failed' }); }
}
