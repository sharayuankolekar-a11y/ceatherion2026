import { Router } from 'express';
import { supabaseConfigured } from '../config/env.js';
import { env } from '../config/env.js';
export const healthRouter = Router().get('/', (_req, res) => res.json({ status: 'ok', storage: supabaseConfigured ? 'supabase' : (env.NODE_ENV === 'production' ? 'unavailable' : 'local-development'), ledger: env.LEDGER_MODE, supabaseConfigured, timestamp: new Date().toISOString() }));
