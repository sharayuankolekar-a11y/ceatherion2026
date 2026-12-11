import type { Request, Response, NextFunction } from 'express';
import multer from 'multer';
import { env } from '../config/env.js';
export function notFound(_req: Request, res: Response) { res.status(404).json({ error: 'Route not found' }); }
export function errorHandler(err: unknown, _req: Request, res: Response, _next: NextFunction) {
  if (err instanceof multer.MulterError) return res.status(err.code === 'LIMIT_FILE_SIZE' ? 413 : 400).json({ error: err.code === 'LIMIT_FILE_SIZE' ? 'File exceeds configured size limit' : 'Upload rejected' });
  if (err && typeof err === 'object' && 'statusCode' in err && typeof err.statusCode === 'number' && err.statusCode >= 400 && err.statusCode <= 503) return res.status(err.statusCode).json({ error: err instanceof Error ? err.message : 'Authorization failed' });
  const message = err instanceof Error ? err.message : 'Unexpected error';
  if (/exceeds .*limit|too large/i.test(message)) return res.status(413).json({ error: 'Document exceeds configured processing limits' });
  if (/supabase.*(not configured|required|credentials)/i.test(message)) return res.status(503).json({ error: 'Service unavailable: Supabase backend is not configured' });
  const status = /PDF|file|storage key|unsafe/i.test(message) ? 400 : 500;
  return res.status(status).json({ error: status === 500 && env.NODE_ENV === 'production' ? 'Internal server error' : message, ...(env.NODE_ENV !== 'production' && status === 500 ? { detail: err instanceof Error ? err.stack : undefined } : {}) });
}
