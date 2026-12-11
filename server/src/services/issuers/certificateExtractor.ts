import { PDFParse } from 'pdf-parse';
import { PNG } from 'pngjs';
import jsQRModule from 'jsqr';
const decodeQr = (jsQRModule as unknown as { default?: typeof jsQRModule.default }).default ?? (jsQRModule as unknown as typeof jsQRModule.default);
import { env } from '../../config/env.js';
import {
  extractCredentialFields,
  extractPdfStreamText,
  PdfParseAdapter,
  TesseractCliOcrProvider,
  type OcrProvider,
  type PdfInspection,
  type PdfParserAdapter,
} from '../fraud-detection/analyze.js';
import type { ExtractedCertificateInfo, ExtractedFieldValue } from './issuerAdapter.js';

export function normalizeCredentialText(value: string): string {
  return value
    .normalize('NFKC')
    .replace(/\s+/g, ' ')
    .trim();
}

function makeField(
  raw: string | undefined | null,
  source: ExtractedFieldValue['source'],
  confidence?: number
): ExtractedFieldValue | null {
  if (!raw) return null;
  const cleaned = raw.replace(/\s+/g, ' ').trim();
  if (!cleaned) return null;
  return {
    raw: cleaned,
    normalized: normalizeCredentialText(cleaned).toLowerCase(),
    source,
    ...(confidence === undefined ? {} : { confidence }),
  };
}

export function extractUrlsFromTextAndPdf(buffer: Buffer, text: string): string[] {
  const urls = new Set<string>();
  const urlRegex = /\bhttps?:\/\/[^\s<>()[\]"']+/gi;
  for (const match of text.matchAll(urlRegex)) {
    const cleaned = match[0].replace(/[.,;)]+$/, '');
    if (cleaned) urls.add(cleaned);
  }
  const raw = buffer.toString('latin1');
  for (const match of raw.matchAll(/\/URI\s*\(([^)\r\n]{4,500})\)/g)) {
    const candidate = (match[1] ?? '').trim();
    if (/^https?:\/\//i.test(candidate)) {
      urls.add(candidate);
    }
  }
  return [...urls].slice(0, 20);
}

export async function decodeQrUrlsFromPdf(buffer: Buffer, maxPages = 2): Promise<string[]> {
  const urls = new Set<string>();
  const parser = new PDFParse({
    data: new Uint8Array(buffer),
    stopAtErrors: false,
    maxImageSize: 20_000_000,
    isEvalSupported: false,
    enableXfa: false,
  });
  try {
    const rendered = await parser.getScreenshot({
      partial: Array.from({ length: maxPages }, (_, idx) => idx + 1),
      desiredWidth: 1600,
      imageBuffer: true,
      imageDataUrl: false,
    });
    for (const page of rendered.pages ?? []) {
      if (!page?.data) continue;
      try {
        const png = PNG.sync.read(Buffer.from(page.data));
        const qr = decodeQr(new Uint8ClampedArray(png.data), png.width, png.height);
        if (qr?.data) {
          const val = qr.data.trim();
          if (val) urls.add(val);
        }
      } catch {
        // Ignore individual page decode failures
      }
    }
  } catch {
    // Rendering may fail on malformed or minimal test PDFs
  } finally {
    await parser.destroy();
  }
  return [...urls];
}

const COURSERA_BOILERPLATE_PATTERNS = [
  /\ban\s+online\s+(?:non-credit\s+)?course\s+authorized\s+by\b/i,
  /\band\s+offered\s+through\s+coursera\b/i,
  /^has\s+successfully\s+completed\b/i,
  /\binstructor\s+network\b/i,
  /\bis\s+comprised\s+of\s+professionals\b/i,
  /^verify\s+at\b/i,
  /^https?:\/\//i,
  /coursera\s+has\s+confirmed/i,
  /c\s+o\s+u\s+r\s+s\s+e\s+r\s+a/i,
  /this\s+certificate\s+attests/i,
  /^--\s*\d+\s+of\s+\d+\s*--$/i,
];

function isBoilerplateLine(line: string): boolean {
  return COURSERA_BOILERPLATE_PATTERNS.some(pattern => pattern.test(line));
}

function collapseLetterSpacedDate(line: string): string | null {
  // Collapses "O c t 1 8 , 2 0 2 5" -> "Oct 18, 2025"
  const compact = line.replace(/\s+/g, '');
  const m = compact.match(/^([A-Za-z]{3,9})(\d{1,2}),(\d{4})$/);
  if (!m) return null;
  return `${m[1]} ${m[2]}, ${m[3]}`;
}

function isDateLine(line: string): boolean {
  if (collapseLetterSpacedDate(line)) return true;
  return /^(?:[A-Za-z]{3,9}\s+\d{1,2},?\s+\d{4}|(?:\d{1,4}[./-]){2}\d{1,4})$/i.test(line);
}

function extractCourseraSpecificFields(
  text: string,
  source: 'PDF_TEXT' | 'OCR',
  confidence?: number
): Partial<Record<'holderName' | 'courseName' | 'certificateId' | 'issuerName' | 'issueDate', ExtractedFieldValue>> {
  const out: Partial<Record<'holderName' | 'courseName' | 'certificateId' | 'issuerName' | 'issueDate', ExtractedFieldValue>> = {};
  const lines = text
    .split(/\r?\n/)
    .map(l => l.replace(/\s+/g, ' ').trim())
    .filter(Boolean);

  // Check for letter-spaced or standard date lines
  for (const line of lines.slice(0, 6)) {
    const collapsed = collapseLetterSpacedDate(line);
    if (collapsed) {
      const dateField = makeField(collapsed, source, confidence);
      if (dateField) out.issueDate = dateField;
      break;
    }
  }

  // Layout A (modern Coursera PDF):
  //   <Date>
  //   <Holder Name>
  //   <Course Title>
  //   an online [non-credit] course authorized by <Partner> and offered through Coursera
  //   has successfully completed
  const authIdx = lines.findIndex(line =>
    /\ban\s+online\s+(?:non-credit\s+)?course\s+authorized\s+by\b/i.test(line) ||
    /\band\s+offered\s+through\s+coursera\b/i.test(line)
  );
  if (authIdx > 0) {
    const candidateLines = lines
      .slice(0, authIdx)
      .filter(line => !isBoilerplateLine(line) && !isDateLine(line));
    if (candidateLines.length >= 2) {
      const holder = makeField(candidateLines[candidateLines.length - 2], source, confidence);
      const course = makeField(candidateLines[candidateLines.length - 1], source, confidence);
      if (holder) out.holderName = holder;
      if (course) out.courseName = course;
    } else if (candidateLines.length === 1) {
      const course = makeField(candidateLines[0], source, confidence);
      if (course) out.courseName = course;
    }
  }

  // Layout B (classic Coursera PDF): "<Name> has successfully completed <Course>"
  if (!out.holderName || !out.courseName) {
    const completedMatch = text.match(
      /([A-Z][A-Za-z.'-]*(?:\s+[A-Z][A-Za-z.'-]*){0,5})\s+has\s+successfully\s+completed\s+(?:the\s+online\s+(?:course|specialization)\s+)?([^\r\n.]{3,140})/i
    );
    if (completedMatch) {
      const rawHolder = completedMatch[1]?.trim() ?? '';
      const rawCourse = completedMatch[2]?.replace(/\s+an\s+online.*$/i, '').trim() ?? '';
      if (!out.holderName && rawHolder && !isBoilerplateLine(rawHolder)) {
        const nameField = makeField(rawHolder, source, confidence);
        if (nameField) out.holderName = nameField;
      }
      if (!out.courseName && rawCourse && !isBoilerplateLine(rawCourse)) {
        const courseField = makeField(rawCourse, source, confidence);
        if (courseField) out.courseName = courseField;
      }
    }
  }

  // Layout C: Line immediately before/after "has successfully completed", excluding provider descriptions
  if (!out.holderName || !out.courseName) {
    const idx = lines.findIndex(line => /^has\s+successfully\s+completed/i.test(line));
    if (idx > 0) {
      const before = lines[idx - 1] ?? '';
      const after = lines[idx + 1] ?? '';
      if (!out.holderName && before && !isBoilerplateLine(before) && !isDateLine(before)) {
        const candidate = makeField(before, source, confidence);
        if (candidate) out.holderName = candidate;
      }
      if (!out.courseName && after && !isBoilerplateLine(after) && !isDateLine(after)) {
        const courseCandidate = makeField(after, source, confidence);
        if (courseCandidate) out.courseName = courseCandidate;
      }
    }
  }

  // Coursera URL certificate ID extraction
  const verifyIdMatch = text.match(/coursera\.org\/(?:account\/accomplishments\/)?(?:verify|certificate)\/([A-Z0-9_-]{2,64})/i);
  if (verifyIdMatch?.[1]) {
    const idField = makeField(verifyIdMatch[1], source, confidence);
    if (idField) out.certificateId = idField;
  }

  // Coursera platform detection
  if (/\bcoursera\b/i.test(text)) {
    const issuerField = makeField('Coursera', source, confidence);
    if (issuerField) out.issuerName = issuerField;
  }

  return out;
}

export async function extractCertificateInformation(
  buffer: Buffer,
  options: {
    parser?: PdfParserAdapter;
    ocrProvider?: OcrProvider;
    inspection?: PdfInspection;
    ocrText?: string;
    ocrConfidence?: number;
  } = {}
): Promise<ExtractedCertificateInfo> {
  const parser = options.parser ?? new PdfParseAdapter();
  let inspection = options.inspection;
  if (!inspection) {
    try {
      inspection = await parser.inspect(buffer, env.MAX_ANALYSIS_PAGES, env.MAX_ANALYSIS_TIMEOUT_MS);
    } catch {
      inspection = undefined;
    }
  }

  let text = inspection?.text ?? '';
  let textSource: ExtractedCertificateInfo['textSource'] =
    inspection?.textSource ?? 'UNAVAILABLE';
  let ocrText = options.ocrText ?? '';
  let ocrConfidence = options.ocrConfidence;

  if (!text.trim()) {
    const streamText = extractPdfStreamText(buffer);
    if (streamText.trim()) {
      text = streamText;
      textSource = 'PDF_LITERAL_FALLBACK';
    }
  }

  if (!text.trim() && !ocrText) {
    const ocrProvider =
      options.ocrProvider ??
      (env.OCR_PROVIDER === 'tesseract' ? new TesseractCliOcrProvider() : undefined);
    if (ocrProvider) {
      try {
        const ocr = await ocrProvider.extractText(buffer);
        ocrText = ocr.text.slice(0, 100_000);
        ocrConfidence = ocr.confidence;
        if (ocrText.trim()) {
          textSource = 'OCR';
        }
      } catch {
        // OCR failure is handled gracefully
      }
    }
  }

  const primaryText = text.trim() ? text : ocrText;
  const primarySource: 'PDF_TEXT' | 'OCR' = text.trim() ? 'PDF_TEXT' : 'OCR';

  const generic = extractCredentialFields(primaryText, primarySource, ocrConfidence);
  const courseraSpecific = extractCourseraSpecificFields(primaryText, primarySource, ocrConfidence);

  const qrDecodedUrls = await decodeQrUrlsFromPdf(buffer);
  const textUrls = extractUrlsFromTextAndPdf(buffer, `${text}\n${ocrText}`);
  const verificationUrls = [...new Set([...textUrls, ...qrDecodedUrls])];

  // Fallback: extract certificate ID from verification URLs if not found in text
  let certificateId =
    makeField(generic.certificateId?.value, primarySource, ocrConfidence) ??
    courseraSpecific.certificateId ??
    null;
  if (!certificateId) {
    for (const url of verificationUrls) {
      const m = url.match(/coursera\.org\/(?:account\/accomplishments\/)?(?:verify|certificate)\/([A-Z0-9_-]{2,64})/i);
      if (m?.[1]) {
        certificateId = makeField(m[1], qrDecodedUrls.includes(url) ? 'QR_CODE' : 'PDF_ANNOTATION');
        break;
      }
    }
  }

  const holderName =
    makeField(generic.studentName?.value, primarySource, ocrConfidence) ??
    courseraSpecific.holderName ??
    null;
  const courseName =
    makeField(generic.courseName?.value, primarySource, ocrConfidence) ??
    courseraSpecific.courseName ??
    null;
  const issuerName =
    makeField(generic.institutionName?.value, primarySource, ocrConfidence) ??
    courseraSpecific.issuerName ??
    null;
  const issueDate = makeField(generic.issueDate?.value, primarySource, ocrConfidence);

  return {
    holderName,
    courseName,
    certificateId,
    issuerName,
    issueDate,
    verificationUrls,
    qrDecodedUrls,
    rawTextPreview: primaryText.slice(0, 4000),
    ...(ocrText ? { ocrTextPreview: ocrText.slice(0, 4000) } : {}),
    textSource,
  };
}
