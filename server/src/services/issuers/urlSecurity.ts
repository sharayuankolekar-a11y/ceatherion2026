import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';

export interface UrlValidationResult {
  valid: boolean;
  normalizedUrl?: string;
  reason?: string;
}

export type DnsLookupFn = (hostname: string) => Promise<Array<{ address: string; family: number }>>;

const defaultDnsLookup: DnsLookupFn = async (hostname: string) =>
  lookup(hostname, { all: true, verbatim: true });

export function isPrivateOrReservedIp(ip: string): boolean {
  const clean = ip.trim().toLowerCase();
  if (clean.startsWith('::ffff:')) {
    return isPrivateOrReservedIp(clean.slice(7));
  }
  const version = isIP(clean);
  if (version === 4) {
    const parts = clean.split('.').map(Number);
    if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts as [number, number, number, number];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (version === 6) {
    if (clean === '::' || clean === '::1') return true;
    if (clean.startsWith('fc') || clean.startsWith('fd')) return true;
    if (clean.startsWith('fe80') || clean.startsWith('ff')) return true;
    return false;
  }
  return true;
}

export async function validateSafeExternalUrl(
  rawUrl: string,
  allowedHostnames: ReadonlySet<string>,
  dnsLookup: DnsLookupFn = defaultDnsLookup
): Promise<UrlValidationResult> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { valid: false, reason: 'Malformed verification URL' };
  }

  if (parsed.protocol !== 'https:') {
    return { valid: false, reason: 'Verification URL must use HTTPS' };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, reason: 'Verification URL must not contain embedded credentials' };
  }
  if (parsed.port && parsed.port !== '443') {
    return { valid: false, reason: 'Verification URL uses a disallowed port' };
  }

  const host = parsed.hostname.toLowerCase();
  if (!host || isIP(host) !== 0) {
    return { valid: false, reason: 'Direct IP addresses are not permitted in verification URLs' };
  }
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    return { valid: false, reason: 'Local or internal hostnames are not permitted' };
  }
  if (!allowedHostnames.has(host)) {
    return { valid: false, reason: `Hostname "${host}" is not in the allowlisted issuer domains` };
  }

  try {
    const records = await dnsLookup(host);
    if (!records.length) {
      return { valid: false, reason: 'Issuer hostname did not resolve to any address' };
    }
    if (records.some(record => isPrivateOrReservedIp(record.address))) {
      return { valid: false, reason: 'Issuer hostname resolved to a private or reserved IP address' };
    }
  } catch {
    return { valid: false, reason: 'DNS resolution failed for verification URL' };
  }

  return { valid: true, normalizedUrl: parsed.toString() };
}

export interface SafeFetchResult {
  ok: boolean;
  status: number | null;
  finalUrl: string;
  bodyText: string;
  rejectedReason?: string;
}

export async function safeFetchAllowlistedUrl(
  initialUrl: string,
  allowedHostnames: ReadonlySet<string>,
  options: {
    timeoutMs?: number;
    maxBytes?: number;
    maxRedirects?: number;
    fetchFn?: typeof fetch;
    dnsLookup?: DnsLookupFn;
  } = {}
): Promise<SafeFetchResult> {
  const timeoutMs = options.timeoutMs ?? 8_000;
  const maxBytes = options.maxBytes ?? 1_000_000;
  const maxRedirects = options.maxRedirects ?? 3;
  const fetchFn = options.fetchFn ?? fetch;
  const dnsLookup = options.dnsLookup ?? defaultDnsLookup;

  let currentUrl = initialUrl;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const check = await validateSafeExternalUrl(currentUrl, allowedHostnames, dnsLookup);
    if (!check.valid || !check.normalizedUrl) {
      return {
        ok: false,
        status: null,
        finalUrl: currentUrl,
        bodyText: '',
        rejectedReason: check.reason ?? 'Verification URL failed security validation',
      };
    }

    let response: Response;
    try {
      response = await fetchFn(check.normalizedUrl, {
        method: 'GET',
        redirect: 'manual',
        cache: 'no-store',
        headers: {
          'user-agent': 'CERTISHIELD-Verifier/1.0 (+https://certishield.local)',
          accept: 'text/html,application/xhtml+xml',
        },
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch {
      return {
        ok: false,
        status: null,
        finalUrl: check.normalizedUrl,
        bodyText: '',
        rejectedReason: 'External verification request failed or timed out',
      };
    }

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      if (!location) {
        return {
          ok: false,
          status: response.status,
          finalUrl: check.normalizedUrl,
          bodyText: '',
          rejectedReason: 'Redirect response missing Location header',
        };
      }
      if (hop === maxRedirects) {
        return {
          ok: false,
          status: response.status,
          finalUrl: check.normalizedUrl,
          bodyText: '',
          rejectedReason: 'Too many redirects while fetching verification URL',
        };
      }
      try {
        currentUrl = new URL(location, check.normalizedUrl).toString();
      } catch {
        return {
          ok: false,
          status: response.status,
          finalUrl: check.normalizedUrl,
          bodyText: '',
          rejectedReason: 'Invalid redirect destination URL',
        };
      }
      continue;
    }

    const contentLength = Number(response.headers.get('content-length') ?? '0');
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      return {
        ok: false,
        status: response.status,
        finalUrl: check.normalizedUrl,
        bodyText: '',
        rejectedReason: 'Verification response exceeded maximum allowed size',
      };
    }

    const reader = response.body?.getReader();
    if (!reader) {
      const text = await response.text();
      return {
        ok: response.ok,
        status: response.status,
        finalUrl: check.normalizedUrl,
        bodyText: text.slice(0, maxBytes),
      };
    }

    const chunks: Uint8Array[] = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel();
          return {
            ok: false,
            status: response.status,
            finalUrl: check.normalizedUrl,
            bodyText: '',
            rejectedReason: 'Verification response exceeded maximum allowed size',
          };
        }
        chunks.push(value);
      }
    }

    const merged = Buffer.concat(chunks).toString('utf8');
    return {
      ok: response.ok,
      status: response.status,
      finalUrl: check.normalizedUrl,
      bodyText: merged,
    };
  }

  return {
    ok: false,
    status: null,
    finalUrl: currentUrl,
    bodyText: '',
    rejectedReason: 'Verification request aborted',
  };
}
