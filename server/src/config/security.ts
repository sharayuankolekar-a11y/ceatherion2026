import { timingSafeEqual } from 'node:crypto';
import type { HelmetOptions } from 'helmet';

export function safeHexEqual(a: string, b: string): boolean {
  if (!/^[a-f0-9]{64}$/i.test(a) || !/^[a-f0-9]{64}$/i.test(b)) return false;
  const left = Buffer.from(a, 'hex'); const right = Buffer.from(b, 'hex');
  return left.length === right.length && timingSafeEqual(left, right);
}

const DEFAULT_SUPABASE_HOST = 'ijadlhvhqpaxebgnwhuh.supabase.co';

export function buildHelmetOptions(supabaseUrl?: string): HelmetOptions {
  const connectSrc = new Set<string>([
    "'self'",
    `https://${DEFAULT_SUPABASE_HOST}`,
    `wss://${DEFAULT_SUPABASE_HOST}`,
  ]);

  if (supabaseUrl) {
    try {
      const parsed = new URL(supabaseUrl);
      if (parsed.protocol === 'https:') {
        connectSrc.add(parsed.origin);
        connectSrc.add(`wss://${parsed.host}`);
      }
    } catch {
      // Ignore malformed URL; default allowlist remains intact
    }
  }

  return {
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        baseUri: ["'self'"],
        fontSrc: ["'self'", 'https:', 'data:'],
        formAction: ["'self'"],
        frameAncestors: ["'self'"],
        frameSrc: ["'self'", 'blob:'],
        imgSrc: ["'self'", 'data:', 'blob:'],
        objectSrc: ["'none'"],
        scriptSrc: ["'self'"],
        scriptSrcAttr: ["'none'"],
        styleSrc: ["'self'", 'https:', "'unsafe-inline'"],
        connectSrc: [...connectSrc],
        upgradeInsecureRequests: [],
      },
    },
  };
}
