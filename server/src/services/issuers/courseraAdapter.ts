import type {
  IssuerAdapterOptions,
  IssuerVerificationAdapter,
  IssuerVerificationResult,
  OfficialCredentialRecord,
} from './issuerAdapter.js';
import { safeFetchAllowlistedUrl } from './urlSecurity.js';

const COURSERA_ALLOWED_HOSTNAMES = new Set(['coursera.org', 'www.coursera.org']);

function decodeHtmlEntities(input: string, collapseNewlines = true): string {
  const decoded = input
    .replace(/&#x([0-9a-f]+);/gi, (_, hex: string) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec: string) => String.fromCodePoint(parseInt(dec, 10)))
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&apos;/gi, "'")
    .replace(/&nbsp;/gi, ' ');
  return collapseNewlines
    ? decoded.replace(/\s+/g, ' ').trim()
    : decoded.replace(/[ \t\r]+/g, ' ').replace(/\n\s*\n+/g, '\n').trim();
}

function stripTags(html: string): string {
  return decodeHtmlEntities(
    html
      .replace(/<title[\s\S]*?<\/title>/gi, ' ')
      .replace(/<script[\s\S]*?<\/script>/gi, ' ')
      .replace(/<style[\s\S]*?<\/style>/gi, ' ')
      .replace(/<[^>]+>/g, ' ')
  );
}

function stripTagsPreservingBlocks(html: string): string {
  return decodeHtmlEntities(
    html
      .replace(/<title[\s\S]*?<\/title>/gi, '\n')
      .replace(/<script[\s\S]*?<\/script>/gi, '\n')
      .replace(/<style[\s\S]*?<\/style>/gi, '\n')
      .replace(/<footer[\s\S]*?<\/footer>/gi, '\n')
      .replace(/<nav[\s\S]*?<\/nav>/gi, '\n')
      .replace(/<(?:\/(?:p|div|section|article|h[1-6]|li|tr|td|th|header)|br\s*\/?)>/gi, '\n')
      .replace(/<[^>]+>/g, ' '),
    false
  );
}

function sanitizeCourseName(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const hasPageBloat = /\b(?:already enrolled|ratings\)|what you will learn|skills you will gain|coursera footer|enroll for free)\b/i.test(raw);
  let cleaned = raw
    .replace(/\s*\|\s*Coursera.*$/i, '')
    .replace(/^(?:Completion|Course)\s+Certificate\s+for\s+/i, '')
    .replace(/\s+\d(?:\.\d)?\s*\([\d,]+\s+ratings?\).*$/i, '')
    .replace(/\s+\|\s*[\d,]+\s+already\s+enrolled.*$/i, '')
    .replace(/\s+(?:Enroll for Free|What you will learn|Skills you will gain|Coursera Footer|©\s*\d{4}).*$/i, '')
    .replace(/\s+/g, ' ')
    .trim();

  // Deduplicate repeated title prefix (e.g., "Introduction to Java Introduction to Java LearnQuest" -> "Introduction to Java")
  const repeatedPrefix = cleaned.match(/^(.{3,80}?)\s+\1(?:\s+.*)?$/i);
  if (repeatedPrefix?.[1]) {
    cleaned = repeatedPrefix[1].trim();
  } else if (hasPageBloat) {
    return null;
  }

  if (
    !cleaned ||
    cleaned.length > 160 ||
    /^(?:coursera|verify|completion certificate)$/i.test(cleaned) ||
    /\b(?:already enrolled|ratings\)|what you will learn|skills you will gain|coursera footer)\b/i.test(cleaned)
  ) {
    return null;
  }
  return cleaned;
}

function extractMetaContent(html: string, key: string): string | null {
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const pattern = new RegExp(
    `<meta[^>]+(?:name|property)=["']${escaped}["'][^>]+content=["']([^"']+)["']`,
    'i'
  );
  const reversePattern = new RegExp(
    `<meta[^>]+content=["']([^"']+)["'][^>]+(?:name|property)=["']${escaped}["']`,
    'i'
  );
  const match = html.match(pattern)?.[1] ?? html.match(reversePattern)?.[1];
  return match ? decodeHtmlEntities(match) : null;
}

function detectAntiBotOrBlocked(status: number | null, html: string): boolean {
  if (status === 401 || status === 403 || status === 429) return true;
  const lower = html.toLowerCase();
  return (
    lower.includes('cf-browser-verification') ||
    lower.includes('attention required! | cloudflare') ||
    lower.includes('g-recaptcha') ||
    lower.includes('hcaptcha') ||
    lower.includes('verify you are human') ||
    lower.includes('access denied') ||
    lower.includes('enable javascript and cookies to continue')
  );
}

function parseCourseraHtml(html: string, url: string): OfficialCredentialRecord | null {
  const certificateIdFromUrl =
    url.match(/\/(?:verify|certificate)\/([A-Z0-9_-]{2,64})/i)?.[1] ?? null;

  // 1. Check JSON-LD blocks if present
  let ldHolder: string | null = null;
  let ldCourse: string | null = null;
  let ldId: string | null = null;
  for (const match of html.matchAll(/<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)) {
    try {
      const parsed = JSON.parse(match[1] ?? '{}') as Record<string, unknown>;
      if (typeof parsed.name === 'string' && !ldCourse) ldCourse = decodeHtmlEntities(parsed.name);
      const recipient = parsed.recipient as Record<string, unknown> | undefined;
      if (recipient && typeof recipient.name === 'string') ldHolder = decodeHtmlEntities(recipient.name);
      if (typeof parsed.identifier === 'string') ldId = decodeHtmlEntities(parsed.identifier);
    } catch {
      // Ignore malformed JSON-LD
    }
  }

  // 2. Check OpenGraph / standard meta tags & title
  const ogTitle = extractMetaContent(html, 'og:title');
  const ogDescription = extractMetaContent(html, 'og:description') ?? extractMetaContent(html, 'description');
  const titleText = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]
    ? decodeHtmlEntities(html.match(/<title[^>]*>([\s\S]*?)<\/title>/i)![1]!)
    : null;

  const visibleText = stripTags(html);
  const blockText = stripTagsPreservingBlocks(html);

  // Common Coursera verification text: "Completed by <Name>" or "<Name>'s account is verified. Coursera certifies their successful completion of <Course>"
  let holderName = ldHolder;
  let courseName = sanitizeCourseName(ldCourse);

  const verifiedSentence = blockText.match(
    /([A-Z][A-Za-z.'-]*(?:\s+[A-Z][A-Za-z.'-]*){0,5})'s account is verified\.\s*Coursera certifies their successful completion of\s+([^\n]+)/
  );
  if (verifiedSentence) {
    holderName = holderName ?? verifiedSentence[1]?.trim() ?? null;
    courseName = courseName ?? sanitizeCourseName(verifiedSentence[2]);
  }

  if (!holderName) {
    const completedBy =
      visibleText.match(
        /Completed by\s+(.+?)(?=\s+(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2},?\s+\d{4}|\d+\s+hours?|Certificate\s*ID|Verify|Coursera|[A-Za-z.'-]+'s account)|$)/i
      )?.[1] ??
      ogDescription?.match(/(?:earned by|completed by|awarded to)\s+([A-Z][A-Za-z.'-]+(?:\s+[A-Z][A-Za-z.'-]+){0,4})/i)?.[1];
    if (completedBy) {
      holderName = completedBy
        .replace(/\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2},?\s+\d{4}.*$/i, '')
        .trim();
    }
  }

  if (!courseName) {
    courseName = sanitizeCourseName(ogTitle) ?? sanitizeCourseName(titleText);
  }

  if (!holderName && !courseName) {
    return null;
  }

  const revoked = /\b(revoked|invalidated|withdrawn)\b/i.test(visibleText);
  const certificateIdFromText =
    visibleText.match(/Certificate\s*ID\s*[:#\-]?\s*([A-Z0-9_-]{2,64})/i)?.[1] ?? null;
  return {
    holderName,
    courseName,
    certificateId: ldId ?? certificateIdFromUrl ?? certificateIdFromText,
    issuer: 'Coursera',
    credentialStatus: revoked ? 'REVOKED' : holderName && courseName ? 'ACTIVE' : 'UNKNOWN',
  };
}

export class CourseraVerificationAdapter implements IssuerVerificationAdapter {
  readonly adapterId = 'coursera-public-verify';
  readonly issuerDisplayName = 'Coursera';

  supports(url: string): boolean {
    try {
      const parsed = new URL(url.trim());
      return COURSERA_ALLOWED_HOSTNAMES.has(parsed.hostname.toLowerCase());
    } catch {
      return false;
    }
  }

  async verify(url: string, options: IssuerAdapterOptions = {}): Promise<IssuerVerificationResult> {
    const now = new Date().toISOString();
    const fetched = await safeFetchAllowlistedUrl(url, COURSERA_ALLOWED_HOSTNAMES, {
      timeoutMs: options.timeoutMs ?? 8_000,
      maxBytes: options.maxBytes ?? 1_000_000,
      fetchFn: options.fetchFn,
      dnsLookup: options.dnsLookup,
    });

    if (fetched.rejectedReason) {
      return {
        adapterId: this.adapterId,
        issuerDisplayName: this.issuerDisplayName,
        verificationUrl: url,
        finalUrl: fetched.finalUrl,
        httpStatus: fetched.status,
        retrievalStatus: 'URL_REJECTED',
        officialRecord: null,
        explanation: fetched.rejectedReason,
        securityWarnings: [fetched.rejectedReason],
        retrievedAt: now,
      };
    }

    if (fetched.status === 404) {
      return {
        adapterId: this.adapterId,
        issuerDisplayName: this.issuerDisplayName,
        verificationUrl: url,
        finalUrl: fetched.finalUrl,
        httpStatus: 404,
        retrievalStatus: 'NOT_FOUND',
        officialRecord: null,
        explanation: 'Coursera returned HTTP 404 for this verification URL.',
        securityWarnings: [],
        retrievedAt: now,
      };
    }

    if (detectAntiBotOrBlocked(fetched.status, fetched.bodyText)) {
      return {
        adapterId: this.adapterId,
        issuerDisplayName: this.issuerDisplayName,
        verificationUrl: url,
        finalUrl: fetched.finalUrl,
        httpStatus: fetched.status,
        retrievalStatus: 'BLOCKED_OR_ANTI_BOT',
        officialRecord: null,
        explanation:
          'Official Coursera verification page could not be retrieved because it is protected by access controls or anti-bot verification.',
        securityWarnings: [],
        retrievedAt: now,
      };
    }

    if (!fetched.ok) {
      return {
        adapterId: this.adapterId,
        issuerDisplayName: this.issuerDisplayName,
        verificationUrl: url,
        finalUrl: fetched.finalUrl,
        httpStatus: fetched.status,
        retrievalStatus: 'NETWORK_ERROR',
        officialRecord: null,
        explanation: `Official Coursera verification page returned HTTP ${fetched.status ?? 'unknown'}.`,
        securityWarnings: [],
        retrievedAt: now,
      };
    }

    const parsed = parseCourseraHtml(fetched.bodyText, fetched.finalUrl);
    if (!parsed) {
      return {
        adapterId: this.adapterId,
        issuerDisplayName: this.issuerDisplayName,
        verificationUrl: url,
        finalUrl: fetched.finalUrl,
        httpStatus: fetched.status,
        retrievalStatus: 'DYNAMIC_OR_UNPARSEABLE',
        officialRecord: null,
        explanation:
          'Coursera page returned HTTP 200, but official credential details could not be reliably parsed (page may be client-rendered).',
        securityWarnings: [],
        retrievedAt: now,
      };
    }

    return {
      adapterId: this.adapterId,
      issuerDisplayName: this.issuerDisplayName,
      verificationUrl: url,
      finalUrl: fetched.finalUrl,
      httpStatus: fetched.status,
      retrievalStatus: 'VERIFIED_RECORD_FOUND',
      officialRecord: parsed,
      explanation: 'Official Coursera verification record was retrieved and parsed.',
      securityWarnings: [],
      retrievedAt: now,
    };
  }
}
