import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import { env } from './config/env.js';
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
app.use(helmet()); app.use(cors({ origin: [...new Set(['http://localhost:5173', ...env.CORS_ORIGIN.split(',').map(s => s.trim())])], credentials: true }));
app.use(express.json({ limit: '128kb' })); app.use(rateLimiter());
app.use('/api/health', healthRouter); app.use('/api/certificates', certificateRouter); app.use('/api/verification', verificationRouter); app.use('/api/issuers', issuerRouter); app.use('/api/blockchain', blockchainRouter); app.use('/api/audit', auditRouter);
app.use(notFound); app.use(errorHandler);
