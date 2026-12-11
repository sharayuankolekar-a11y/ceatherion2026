import { Router } from 'express';
import { authenticateUser } from '../middleware/authenticate.js';
import { authorizeRole } from '../middleware/authorize.js';
import { getAuditLogs } from '../services/audit/audit.js';
export const auditRouter = Router().use(authenticateUser, authorizeRole('SUPER_ADMIN')).get('/logs', async (req, res, next) => { try { const limit = Math.max(1, Math.min(500, Number(req.query.limit) || 100)); res.json(await getAuditLogs(limit)); } catch (e) { next(e); } });
