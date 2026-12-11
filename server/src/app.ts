import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import { existsSync } from 'node:fs';
import { dirname, extname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { env } from './config/env.js';
import { buildHelmetOptions } from './config/security.js';
import { rateLimiter } from './middleware/rateLimiter.js';
import { errorHandler, notFound } from './middleware/errorHandler.js';
import { healthRouter } from './routes/health.routes.js';
import { certificateRouter } from './routes/certificate.routes.js';
import { verificationRouter } from './routes/verification.routes.js';
import { issuerRouter } from './routes/issuer.routes.js';
import { blockchainRouter } from './routes/blockchain.routes.js';
import { auditRouter } from './routes/audit.routes.js';

export const app = express();
app.disable('x-powered-by'); app.set('trust proxy', 1);
app.use(helmet(buildHelmetOptions(env.SUPABASE_URL))); app.use(cors({ origin: [...new Set(['http://localhost:5173', ...env.CORS_ORIGIN.split(',').map(s => s.trim())])], credentials: true }));
app.use(express.json({ limit: '128kb' })); app.use(rateLimiter());
app.use('/api/health', healthRouter); app.use('/api/certificates', certificateRouter); app.use('/api/verification', verificationRouter); app.use('/api/issuers', issuerRouter); app.use('/api/issuer', issuerRouter); app.use('/api/blockchain', blockchainRouter); app.use('/api/audit', auditRouter);

const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../../');
const frontendDist = resolve(repositoryRoot, 'frontend', 'dist');
const frontendIndex = resolve(frontendDist, 'index.html');
const isApiPath = (path: string) => path === '/api' || path.startsWith('/api/');

if (existsSync(frontendIndex)) {
  const staticFrontend = express.static(frontendDist, { index: false, fallthrough: true });
  app.use((req, res, next) => isApiPath(req.path) ? next() : staticFrontend(req, res, next));
  app.use((req, res, next) => {
    if (isApiPath(req.path) || (req.method !== 'GET' && req.method !== 'HEAD') || extname(req.path) !== '' || !req.accepts('html')) return next();
    res.sendFile(frontendIndex, error => { if (error) next(error); });
  });
}

app.use(notFound); app.use(errorHandler);
