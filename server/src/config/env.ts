import 'dotenv/config';
import { z } from 'zod';

const schema = z.object({
  PORT: z.coerce.number().int().positive().default(3000),
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  SUPABASE_URL: z.string().url().optional().or(z.literal('')),
  SUPABASE_ANON_KEY: z.string().optional(),
  SUPABASE_SERVICE_ROLE_KEY: z.string().optional(),
  SUPABASE_STORAGE_BUCKET: z.string().default('certificates-private'),
  CORS_ORIGIN: z.string().default('http://localhost:5173'),
  MAX_FILE_SIZE_MB: z.coerce.number().positive().max(100).default(10),
  LEDGER_MODE: z.enum(['local', 'supabase']).default('local'),
  LOCAL_STORAGE_DIR: z.string().default('./.data/uploads'),
  LOCAL_LEDGER_FILE: z.string().default('./.data/ledger.json'),
  LOCAL_AUDIT_FILE: z.string().default('./.data/audit.jsonl'),
  OCR_PROVIDER: z.string().default('none'),
  OCR_TESSERACT_PATH: z.string().optional(),
  OCR_TIMEOUT_MS: z.coerce.number().int().positive().max(60_000).default(10_000),
  MAX_ANALYSIS_SIZE_MB: z.coerce.number().positive().max(25).default(10),
  MAX_ANALYSIS_PAGES: z.coerce.number().int().positive().max(100).default(20),
  MAX_ANALYSIS_TIMEOUT_MS: z.coerce.number().int().positive().max(60_000).default(12_000),
  AI_ANALYSIS_URL: z.string().url().optional().or(z.literal('')),
  AI_ANALYSIS_API_KEY: z.string().optional(),
  AI_PROVIDER_NAME: z.string().default('configured-http-ai'),
  AI_ANALYSIS_TIMEOUT_MS: z.coerce.number().int().positive().max(30_000).default(8_000),
  ISSUER_KEY_ENCRYPTION_KEY: z.string().optional()
}).superRefine((v, ctx) => {
  if (v.LEDGER_MODE === 'supabase' && (!v.SUPABASE_URL || !v.SUPABASE_SERVICE_ROLE_KEY))
    ctx.addIssue({ code: 'custom', message: 'Supabase URL and service role key required for LEDGER_MODE=supabase' });
  if (v.NODE_ENV === 'production' && v.LEDGER_MODE !== 'supabase')
    ctx.addIssue({ code: 'custom', message: 'Production requires LEDGER_MODE=supabase; local ledger storage is development-only' });
  if (Boolean(v.AI_ANALYSIS_URL) !== Boolean(v.AI_ANALYSIS_API_KEY))
    ctx.addIssue({ code: 'custom', message: 'AI_ANALYSIS_URL and AI_ANALYSIS_API_KEY must be configured together' });
  if (v.OCR_PROVIDER !== 'none' && v.OCR_PROVIDER !== 'tesseract')
    ctx.addIssue({ code: 'custom', message: 'OCR_PROVIDER must be none or tesseract' });
});

export const env = schema.parse(process.env);
export const supabaseConfigured = Boolean(env.SUPABASE_URL && env.SUPABASE_SERVICE_ROLE_KEY);
