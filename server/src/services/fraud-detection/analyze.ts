import { createHash } from 'node:crypto';
import { execFile as execFileCallback } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inflateSync } from 'node:zlib';
import { PDFParse } from 'pdf-parse';
import { z } from 'zod';
import { env } from '../../config/env.js';
import { validatePdfBuffer } from '../../middleware/uploadSecurity.js';

const execFile = promisify(execFileCallback);
export type Severity = 'LOW'|'MEDIUM'|'HIGH';
export interface Anomaly { code: string; severity: Severity; evidence: string; explanation: string; source: 'HEURISTIC'|'AI'; weight?: number }
export interface ExtractedField { value: string; source: 'PDF_TEXT'|'OCR'; confidence?: number }
export interface PdfInspection { metadata: Record<string, unknown>; pageCount: number; pageInfo: Array<{ pageNumber: number; width: number; height: number }>; text: string; textSource: 'PDF_PARSE'|'PDF_LITERAL_FALLBACK'|'UNAVAILABLE'; images: Array<{ pageNumber: number; name: string; width: number; height: number; kind: string }> }
export interface PdfParserAdapter { inspect(buffer: Buffer, pageLimit: number, timeoutMs: number): Promise<PdfInspection> }
export interface OcrResult { text: string; confidence?: number }
export interface OcrProvider { readonly name: string; extractText(buffer: Buffer): Promise<OcrResult> }
export interface AiAnalysisInput { metadata: Record<string, unknown>; structure: PdfStructure; text: string; credentialFields: Record<string, ExtractedField | null> }
export interface AiAnalysisProvider { readonly name: string; analyze(input: AiAnalysisInput): Promise<{ anomalies: Array<Omit<Anomaly, 'source'|'weight'>> }> }
export interface DuplicateContentIndex { findOther(fingerprint: string, certificateId: string): Promise<boolean>; remember(fingerprint: string, certificateId: string): Promise<void> }
export interface FraudAnalysisOptions { certificateId?: string; allowExternalAi?: boolean; parser?: PdfParserAdapter; ocrProvider?: OcrProvider; aiProvider?: AiAnalysisProvider; duplicateContentIndex?: DuplicateContentIndex; maxBytes?: number; pageLimit?: number; timeoutMs?: number }
function safeMetadata(info: Record<string, unknown> | undefined, dates: Record<string, unknown>, fingerprints: Array<string|null> | undefined) {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(info ?? {}).slice(0, 40)) {
    if (typeof value === 'string') out[key] = value.slice(0, 500);
    else if (typeof value === 'number' || typeof value === 'boolean' || value === null) out[key] = value;
  }
  out.dates = dates;
  out.parserFingerprints = (fingerprints ?? []).slice(0, 4).map(value => typeof value === 'string' ? value.slice(0, 128) : null);
  return out;
}

function decodePdfLiteral(value: string) {
  const unescaped = value.replace(/\\([nrtbf()\\])/g, (_, ch: string) => ({ n: '\n', r: '\r', t: '\t', b: '\b', f: '\f' }[ch] ?? ch)).replace(/\\([0-7]{1,3})/g, (_, octal: string) => String.fromCharCode(parseInt(octal, 8)));
  if (unescaped.charCodeAt(0) === 0xfe && unescaped.charCodeAt(1) === 0xff) { let out = ''; for (let i = 2; i + 1 < unescaped.length; i += 2) out += String.fromCharCode((unescaped.charCodeAt(i) << 8) | unescaped.charCodeAt(i + 1)); return out; }
  return unescaped;
}
function extractTextOperatorsFromStream(content: string, output: string[]) {
  if (!/\bBT\b/.test(content) || !/\bTj\b|\bTJ\b/.test(content)) return;
  for (const match of content.matchAll(/\(((?:\\.|[^\\)])*)\)\s*Tj/g)) output.push(decodePdfLiteral(match[1] ?? ''));
  for (const array of content.matchAll(/\[((?:\\.|[^\]])*)\]\s*TJ/g)) {
    for (const item of (array[1] ?? '').matchAll(/\(((?:\\.|[^\\)])*)\)/g)) output.push(decodePdfLiteral(item[1] ?? ''));
  }
}
export function extractPdfStreamText(buffer: Buffer): string {
  const source = buffer.toString('latin1');
  const output: string[] = [];
  for (const match of source.matchAll(/<<([\s\S]*?)>>\s*stream\r?\n([\s\S]*?)\r?\nendstream/g)) {
    const dict = match[1] ?? '';
    const rawStream = match[2] ?? '';
    if (/\/FlateDecode\b/.test(dict)) {
      if (rawStream.length > 2_000_000) continue;
      try {
        const inflated = inflateSync(Buffer.from(rawStream, 'latin1'), { maxOutputLength: 2_000_000 }).toString('latin1');
        extractTextOperatorsFromStream(inflated, output);
      } catch {
        // Ignore corrupt or non-zlib streams
      }
    } else {
      extractTextOperatorsFromStream(rawStream, output);
    }
  }
  if (!output.length) {
    for (const stream of source.matchAll(/stream\r?\n([\s\S]*?)\r?\nendstream/g)) {
      extractTextOperatorsFromStream(stream[1] ?? '', output);
    }
  }
  return output.join(' ').replace(/\s+/g, ' ').trim();
}

function timeout<T>(promise: Promise<T>, milliseconds: number, message: string): Promise<T> {
  let timer: NodeJS.Timeout;
  return Promise.race([promise, new Promise<T>((_, reject) => { timer = setTimeout(() => reject(new Error(message)), milliseconds); timer.unref?.(); })]).finally(() => clearTimeout(timer!));
}
export class PdfParseAdapter implements PdfParserAdapter {
  async inspect(buffer: Buffer, pageLimit: number, timeoutMs: number): Promise<PdfInspection> {
    if (buffer.length > env.MAX_ANALYSIS_SIZE_MB * 1024 * 1024) throw new Error('Document exceeds fraud analysis byte limit');
    validatePdfBuffer(buffer);
    const parser = new PDFParse({ data: Buffer.from(buffer), stopAtErrors: false, maxImageSize: 20_000_000, isEvalSupported: false, enableXfa: false });
    try {
      let info: Awaited<ReturnType<typeof parser.getInfo>> | undefined;
      let textResult: Awaited<ReturnType<typeof parser.getText>> | undefined;
      let imageResult: Awaited<ReturnType<typeof parser.getImage>> | undefined;
      let lastError: unknown;

      try {
        info = await timeout(parser.getInfo({ parsePageInfo: true, first: pageLimit }), timeoutMs, 'PDF metadata parsing timed out');
      } catch (e) {
        lastError = e;
      }

      try {
        textResult = await timeout(parser.getText({ first: pageLimit }), timeoutMs, 'PDF text extraction timed out');
      } catch (e) {
        lastError = e;
      }

      if (!info && !textResult) {
        throw lastError instanceof Error ? lastError : new Error('PDF parsing failed');
      }

      try {
        imageResult = await timeout(parser.getImage({ first: Math.min(pageLimit, 5), imageThreshold: 24, imageBuffer: false, imageDataUrl: false }), timeoutMs, 'PDF image inspection timed out');
      } catch {
        // Non-fatal: preserve metadata and text even if image inspection fails
      }

      const pageCount = Math.max(0, Number(info?.total) || 0);
      const dateNode = info && typeof info.getDateNode === 'function' ? info.getDateNode() : {};
      const dates = Object.fromEntries(Object.entries(dateNode).map(([key, value]) => [key, value instanceof Date ? value.toISOString() : value]));
      const parsedText = String(textResult?.text ?? '').slice(0, 500_000);
      const parserHasText = parsedText.replace(/--\s*\d+\s+of\s+\d+\s*--/g, '').trim().length > 0;
      const fallbackText = parserHasText ? '' : extractPdfStreamText(buffer);
      return {
        metadata: safeMetadata(info?.info as Record<string, unknown> | undefined, dates, info?.fingerprints),
        pageCount,
        pageInfo: (info?.pages ?? []).slice(0, pageLimit).map(page => ({ pageNumber: page.pageNumber, width: page.width, height: page.height })),
        text: (parserHasText ? parsedText : fallbackText).slice(0, 500_000),
        textSource: parserHasText ? 'PDF_PARSE' : fallbackText ? 'PDF_LITERAL_FALLBACK' : 'UNAVAILABLE',
        images: (imageResult?.pages ?? []).flatMap(page => (page.images ?? []).map(image => ({ pageNumber: page.pageNumber, name: image.name, width: image.width, height: image.height, kind: String(image.kind) }))).slice(0, 100)
      };
    } finally { await parser.destroy(); }
  }
}

export interface PdfStructure { bytes: number; header: string | null; hasHeader: boolean; hasEof: boolean; pdfVersion: string | null; pageMarkers: number; embeddedImageMarkers: number; fontMarkers: number; fontNames: string[]; javascriptMarkers: boolean; launchActions: boolean; textOperatorCount: number; unusualTextOffsetCount: number; imageCount: number; imageDimensions: Array<{ pageNumber: number; width: number; height: number; kind: string }>; pageCount: number; pageInfo: PdfInspection['pageInfo'] }
export function analyzePdfStructure(buffer: Buffer, parsed?: Pick<PdfInspection, 'pageCount'|'pageInfo'|'images'>): PdfStructure {
  const raw = buffer.toString('latin1');
  const fontNames = [...new Set([...raw.matchAll(/\/BaseFont\s*\/([A-Za-z0-9+_.-]+)/g)].map(match => match[1]!).filter(Boolean))].slice(0, 100);
  const textOffsets = [...raw.matchAll(/(-?\d+(?:\.\d+)?)\s+(-?\d+(?:\.\d+)?)\s+(?:Td|TD)\b/g)].map(match => [Number(match[1]), Number(match[2])]);
  const images = parsed?.images ?? [];
  return { bytes: buffer.length, header: buffer.subarray(0, 8).toString('latin1').match(/^%PDF-\d\.\d/)?.[0] ?? null,
    hasHeader: buffer.subarray(0, 5).toString('ascii') === '%PDF-', hasEof: /%%EOF\s*$/.test(raw), pdfVersion: raw.match(/^%PDF-(\d\.\d)/)?.[1] ?? null,
    pageMarkers: (raw.match(/\/Type\s*\/Page\b/g) ?? []).length, embeddedImageMarkers: (raw.match(/\/Subtype\s*\/Image\b/g) ?? []).length,
    fontMarkers: (raw.match(/\/Type\s*\/Font\b/g) ?? []).length, fontNames, javascriptMarkers: /\/JavaScript|\/JS\s*\(/.test(raw), launchActions: /\/Launch\b/.test(raw),
    textOperatorCount: (raw.match(/\b(?:Tj|TJ|Td|TD|Tm)\b/g) ?? []).length, unusualTextOffsetCount: textOffsets.filter(([x, y]) => Math.abs(x!) > 1000 || Math.abs(y!) > 1000).length,
    imageCount: images.length, imageDimensions: images.map(({ pageNumber, width, height, kind }) => ({ pageNumber, width, height, kind })), pageCount: parsed?.pageCount ?? 0, pageInfo: parsed?.pageInfo ?? [] };
}
export async function extractPdfMetadata(buffer: Buffer): Promise<Record<string, unknown>> { return (await new PdfParseAdapter().inspect(buffer, env.MAX_ANALYSIS_PAGES, env.MAX_ANALYSIS_TIMEOUT_MS)).metadata; }
export async function extractDocumentText(buffer: Buffer): Promise<string> { return (await new PdfParseAdapter().inspect(buffer, env.MAX_ANALYSIS_PAGES, env.MAX_ANALYSIS_TIMEOUT_MS)).text; }

const fieldPatterns = [
  ['studentName', /(?:student\s+name|name\s+of\s+(?:the\s+)?(?:student|candidate)|awarded\s+to|presented\s+to)\s*[:\-]?\s*([^\r\n]{2,100})/i],
  ['institutionName', /(?:institution|university|college|school)\s*(?:name)?\s*[:\-]\s*([^\r\n]{2,120})/i],
  ['certificateId', /(?:certificate\s*(?:no\.?|number|id)|credential\s*id)\s*[:#\-]?\s*([A-Z0-9][A-Z0-9\-/]{2,60})/i],
  ['courseName', /(?:course|degree|program(?:me)?)\s*(?:name|title)?\s*[:\-]\s*([^\r\n]{2,120})/i],
  ['issueDate', /(?:date\s+of\s+issue|issue\s+date|awarded\s+on|issued\s+on|date)\s*[:\-]?\s*((?:\d{1,4}[./-]){2}\d{1,4}|[A-Za-z]+\s+\d{1,2},?\s+\d{4})/i],
  ['grade', /(?:grade|cgpa|gpa|score|classification|class)\s*[:\-]?\s*([A-Z0-9.+/% -]{1,40})/i]
] as const;
export function extractCredentialFields(text: string, source: 'PDF_TEXT'|'OCR' = 'PDF_TEXT', confidence?: number): Record<string, ExtractedField | null> {
  return Object.fromEntries(fieldPatterns.map(([name, pattern]) => { const value = text.match(pattern)?.[1]?.trim().replace(/[.;,]+$/, '').slice(0, 120); return [name, value ? { value, source, ...(confidence === undefined ? {} : { confidence }) } : null]; }));
}

export class TesseractCliOcrProvider implements OcrProvider {
  readonly name = 'tesseract-local';
  constructor(private readonly executable = env.OCR_TESSERACT_PATH || 'tesseract', private readonly timeoutMs = env.OCR_TIMEOUT_MS) {}
  async extractText(buffer: Buffer): Promise<OcrResult> {
    if (buffer.length > env.MAX_ANALYSIS_SIZE_MB * 1024 * 1024) throw new Error('Document exceeds OCR byte limit');
    validatePdfBuffer(buffer);
    const parser = new PDFParse({ data: new Uint8Array(buffer), stopAtErrors: false, maxImageSize: 20_000_000, isEvalSupported: false }); const dir = await mkdtemp(join(tmpdir(), 'certishield-ocr-')); const imagePath = join(dir, 'page.png');
    try {
      const rendered = await timeout(parser.getScreenshot({ partial: [1], desiredWidth: 1600, imageBuffer: true, imageDataUrl: false }), this.timeoutMs, 'OCR page rendering timed out');
      const page = rendered.pages[0]; if (!page?.data) return { text: '' };
      await writeFile(imagePath, Buffer.from(page.data), { flag: 'wx', mode: 0o600 });
      const result = await timeout(execFile(this.executable, [imagePath, 'stdout', '-l', 'eng', 'tsv'], { timeout: this.timeoutMs, maxBuffer: 2_000_000, windowsHide: true }), this.timeoutMs + 500, 'Local OCR timed out');
      const words: string[] = []; const confidences: number[] = [];
      for (const line of result.stdout.split(/\r?\n/).slice(1)) { const cols = line.split('\t'); const word = cols[11]?.trim(); const confidence = Number(cols[10]); if (word) words.push(word); if (word && Number.isFinite(confidence) && confidence >= 0) confidences.push(confidence); }
      return { text: words.join(' '), ...(confidences.length ? { confidence: confidences.reduce((a, b) => a + b, 0) / confidences.length } : {}) };
    } finally { await parser.destroy(); await rm(dir, { recursive: true, force: true }); }
  }
}

const aiSchema = z.object({ anomalies: z.array(z.object({ code: z.string().min(2).max(64), severity: z.enum(['LOW','MEDIUM','HIGH']), evidence: z.string().min(1).max(500), explanation: z.string().min(1).max(1000) })).max(20) });
export class HttpAiAnalysisProvider implements AiAnalysisProvider {
  readonly name: string;
  constructor(private readonly endpoint = env.AI_ANALYSIS_URL!, private readonly apiKey = env.AI_ANALYSIS_API_KEY!, name = env.AI_PROVIDER_NAME) { this.name = name; const parsed = new URL(endpoint); if (parsed.protocol !== 'https:' && !['localhost','127.0.0.1','::1'].includes(parsed.hostname)) throw new Error('AI provider endpoint must use HTTPS'); }
  async analyze(input: AiAnalysisInput) {
    const response = await fetch(this.endpoint, { method: 'POST', redirect: 'error', cache: 'no-store', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + this.apiKey }, body: JSON.stringify({ task: 'Assess possible document anomalies; return evidence-based indicators and no forgery verdict.', documentSummary: { metadata: input.metadata, structure: input.structure, text: input.text.slice(0, 6000), credentialFields: input.credentialFields } }), signal: AbortSignal.timeout(env.AI_ANALYSIS_TIMEOUT_MS) });
    if (!response.ok) throw new Error('AI provider returned HTTP ' + response.status);
    return aiSchema.parse(await response.json());
  }
}

function metaString(metadata: Record<string, unknown>, key: string) { const value = metadata[key]; return typeof value === 'string' && value.trim() ? value.trim() : undefined; }
export function detectDocumentAnomalies(metadata: Record<string, unknown>, structure: PdfStructure, extractedText = '', options: { duplicateContent?: boolean; parseFailure?: boolean } = {}): Anomaly[] {
  const anomalies: Anomaly[] = []; const add = (code: string, severity: Severity, weight: number, evidence: string, explanation: string) => anomalies.push({ code, severity, weight, evidence, explanation, source: 'HEURISTIC' });
  if (options.parseFailure) add('PDF_PARSE_FAILED', 'MEDIUM', 18, 'PDF parser could not fully inspect the document', 'Parser failure can indicate malformed structure or unsupported PDF features; manual inspection is appropriate.');
  if (!structure.hasEof) add('PDF_TRUNCATED', 'MEDIUM', 20, 'Missing terminal %%EOF marker', 'The file may be incomplete or saved by a nonstandard generator.');
  if (structure.javascriptMarkers || structure.launchActions) add('ACTIVE_CONTENT', 'HIGH', 35, 'JavaScript marker=' + structure.javascriptMarkers + '; launch action marker=' + structure.launchActions, 'Active content can pose a security risk and merits manual inspection.');
  const dates = metadata.dates && typeof metadata.dates === 'object' ? metadata.dates as Record<string, unknown> : {};
  const created = metaString(metadata, 'CreationDate'); const modified = metaString(metadata, 'ModDate');
  if (created && modified && created !== modified) add('METADATA_DATE_MISMATCH', 'LOW', 7, 'CreationDate=' + created + '; ModDate=' + modified, 'Different creation and modification times may reflect normal editing and do not establish fraud.');
  const cMs = typeof dates.CreationDate === 'string' ? Date.parse(dates.CreationDate) : Number.NaN; const mMs = typeof dates.ModDate === 'string' ? Date.parse(dates.ModDate) : Number.NaN;
  if (Number.isFinite(cMs) && cMs > Date.now() + 86_400_000) add('FUTURE_CREATION_DATE', 'MEDIUM', 15, 'CreationDate=' + new Date(cMs).toISOString(), 'A future creation date may indicate a clock or metadata inconsistency; verify the source system.');
  if (Number.isFinite(cMs) && Number.isFinite(mMs) && mMs < cMs) add('MODIFICATION_BEFORE_CREATION', 'MEDIUM', 15, 'CreationDate=' + new Date(cMs).toISOString() + '; ModDate=' + new Date(mMs).toISOString(), 'Metadata timestamps conflict; clock or metadata-tool errors can also cause this.');
  const xmpCreated = typeof dates.XmpCreateDate === 'string' ? Date.parse(dates.XmpCreateDate) : Number.NaN;
  if (Number.isFinite(cMs) && Number.isFinite(xmpCreated) && Math.abs(cMs - xmpCreated) > 86_400_000) add('INFO_XMP_DATE_MISMATCH', 'LOW', 6, 'Info CreationDate=' + new Date(cMs).toISOString() + '; XMP CreateDate=' + new Date(xmpCreated).toISOString(), 'PDF Info and XMP timestamps differ by more than one day; exporting software can legitimately rewrite either value.');
  if (!Object.keys(metadata).length) add('NO_METADATA', 'LOW', 2, 'No readable PDF metadata fields were present', 'Missing metadata is common and is not evidence of forgery by itself.');
  const author = metaString(metadata, 'Author'); const creator = metaString(metadata, 'Creator'); const producer = metaString(metadata, 'Producer');
  if (author && author.length > 160) add('UNUSUAL_AUTHOR_FIELD', 'LOW', 3, 'Author field contains ' + author.length + ' characters', 'Unexpectedly long author metadata may be accidental or tool-generated.');
  if (creator && producer && creator.toLowerCase() === producer.toLowerCase()) add('CREATOR_PRODUCER_DUPLICATED', 'LOW', 2, 'Creator and Producer both equal ' + creator.slice(0, 100), 'Repeated tool metadata is a weak consistency signal only.');
  if (structure.fontNames.length > 16) add('UNUSUAL_FONT_VARIATION', 'LOW', 5, 'Found ' + structure.fontNames.length + ' distinct BaseFont names', 'Many fonts may come from legitimate templates or embedded assets; inspect layout with other indicators.');
  if (structure.unusualTextOffsetCount > 3) add('UNUSUAL_TEXT_POSITIONING', 'LOW', 6, 'Found ' + structure.unusualTextOffsetCount + ' text movement operators exceeding 1000 PDF units', 'Large offsets can arise from layout engines; this weak indicator requires visual review.');
  if (structure.imageCount > 40) add('UNUSUAL_IMAGE_COUNT', 'LOW', 4, 'Found ' + structure.imageCount + ' embedded images in the bounded scan', 'Many images may result from scanned pages or design assets; review the document visually when relevant.');
  const extremeImages = structure.imageDimensions.filter(image => image.width <= 1 || image.height <= 1 || image.width * image.height > 20_000_000);
  if (extremeImages.length) add('UNUSUAL_EMBEDDED_IMAGE', 'LOW', 5, extremeImages.length + ' embedded images have tiny or unusually large dimensions', 'Image dimensions may reflect scanners or decorative assets; inspect relevant pages if needed.');
  if (structure.pageCount === 0) add('PAGE_COUNT_UNAVAILABLE', 'LOW', 4, 'PDF parser did not report a page count', 'Unsupported or malformed PDF features can prevent page counting.');
  const certificateIds = [...extractedText.matchAll(/(?:certificate\s*(?:no\.?|number|id)|credential\s*id)\s*[:#\-]?\s*([A-Z0-9][A-Z0-9\-/]{2,60})/gi)].map(match => match[1]!.toUpperCase());
  const uniqueCertificateIds = [...new Set(certificateIds)];
  if (!uniqueCertificateIds.length) add('CERTIFICATE_ID_NOT_FOUND', 'LOW', 4, 'No certificate/credential identifier pattern was found in extracted text', 'Some valid credentials omit a visible ID or use another format; confirm manually.');
  else if (uniqueCertificateIds.length > 1) add('INCONSISTENT_CERTIFICATE_IDS', 'MEDIUM', 14, 'Different identifier values found: ' + uniqueCertificateIds.slice(0, 5).join(', '), 'Multiple IDs may reflect a template or merged pages; confirm the credential identifier with the issuer.');
  if (/\b(fake|sample|template|test certificate)\b/i.test(extractedText)) add('SUSPICIOUS_TEXT_MARKER', 'MEDIUM', 15, 'Extracted text contains a sample, template, test, or fake marker', 'The phrase can appear in demonstrations and is not by itself proof of forgery.');
  if (options.duplicateContent) add('DUPLICATE_TEXT_CONTENT', 'MEDIUM', 18, 'Normalized extracted text matches another analyzed certificate', 'Similar text may reflect duplicate issuance or a shared template; compare identifiers and issuer records.');
  return anomalies;
}

export function calculateFraudRisk(anomalies: Anomaly[]) {
  const score = Math.max(0, Math.min(100, anomalies.reduce((sum, item) => sum + (item.weight ?? ({ LOW: 5, MEDIUM: 15, HIGH: 30 }[item.severity])), 0)));
  return { score, classification: score >= 75 ? 'CRITICAL' : score >= 45 ? 'HIGH' : score >= 20 ? 'MEDIUM' : 'LOW', manualReviewRecommended: score >= 20 || anomalies.some(item => item.severity === 'HIGH') };
}

function mergedFields(text: string, ocrText: string, confidence?: number) {
  const pdfFields = extractCredentialFields(text, 'PDF_TEXT'); const ocrFields = extractCredentialFields(ocrText, 'OCR', confidence);
  return Object.fromEntries(Object.keys(pdfFields).map(key => [key, pdfFields[key] ?? ocrFields[key] ?? null])) as Record<string, ExtractedField | null>;
}
const normalizeText = (value: string) => value.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim().replace(/\s+/g, ' ');

export async function generateFraudAnalysisReport(buffer: Buffer, options: FraudAnalysisOptions = {}) {
  const maxBytes = options.maxBytes ?? env.MAX_ANALYSIS_SIZE_MB * 1024 * 1024;
  if (buffer.length > maxBytes) throw new Error('Document exceeds fraud analysis byte limit');
  validatePdfBuffer(buffer);
  const rawStructure = analyzePdfStructure(buffer); const parser = options.parser ?? new PdfParseAdapter();
  let inspection: PdfInspection | undefined; let parserFailure: string | undefined;
  try { inspection = await timeout(parser.inspect(buffer, options.pageLimit ?? env.MAX_ANALYSIS_PAGES, options.timeoutMs ?? env.MAX_ANALYSIS_TIMEOUT_MS), (options.timeoutMs ?? env.MAX_ANALYSIS_TIMEOUT_MS) + 500, 'Document analysis timed out'); }
  catch (error) { parserFailure = error instanceof Error && /password/i.test(error.name) ? 'PASSWORD_PROTECTED_OR_ENCRYPTED' : 'PDF_PARSER_ERROR'; }
  const metadata = inspection?.metadata ?? {}; const structure = inspection ? analyzePdfStructure(buffer, inspection) : rawStructure;
  const fallbackStreamText = inspection?.text?.trim() ? '' : extractPdfStreamText(buffer);
  const text = inspection?.text?.trim() ? inspection.text : fallbackStreamText;
  const effectiveTextSource = inspection?.text?.trim() ? inspection.textSource : (fallbackStreamText ? 'PDF_LITERAL_FALLBACK' : 'UNAVAILABLE');
  let ocr: { status: 'AVAILABLE'|'NOT_CONFIGURED'|'FAILED'; provider?: string; confidence?: number; errorCode?: string } = { status: 'NOT_CONFIGURED' };
  const ocrProvider = options.ocrProvider ?? (env.OCR_PROVIDER === 'tesseract' ? new TesseractCliOcrProvider() : undefined); let ocrText = '';
  if (ocrProvider && (inspection || !text.trim())) {
    try { const result = await timeout(ocrProvider.extractText(buffer), env.OCR_TIMEOUT_MS + 1000, 'OCR processing timed out'); ocrText = result.text.slice(0, 100_000); ocr = { status: 'AVAILABLE', provider: ocrProvider.name, ...(result.confidence === undefined ? {} : { confidence: Math.max(0, Math.min(100, result.confidence)) }) }; }
    catch { ocr = { status: 'FAILED', provider: ocrProvider.name, errorCode: 'OCR_PROCESSING_FAILED' }; }
  }
  const credentialFields = mergedFields(text, ocrText, ocr.confidence);
  let duplicateCheck: 'CHECKED'|'UNAVAILABLE'|'NOT_CONFIGURED' = 'NOT_CONFIGURED'; let duplicateContent = false;
  if (options.duplicateContentIndex && options.certificateId && (text || ocrText)) {
    const textFingerprint = createHash('sha256').update(normalizeText(text || ocrText)).digest('hex');
    try { duplicateContent = await options.duplicateContentIndex.findOther(textFingerprint, options.certificateId); await options.duplicateContentIndex.remember(textFingerprint, options.certificateId); duplicateCheck = 'CHECKED'; }
    catch { duplicateCheck = 'UNAVAILABLE'; }
  }
  const anomalies = detectDocumentAnomalies(metadata, structure, text + '\n' + ocrText, { duplicateContent, parseFailure: Boolean(parserFailure) });
  const pdfIssueDate = extractCredentialFields(text).issueDate?.value; const ocrIssueDate = extractCredentialFields(ocrText).issueDate?.value;
  if (pdfIssueDate && ocrIssueDate && pdfIssueDate !== ocrIssueDate) anomalies.push({ code: 'OCR_ISSUE_DATE_MISMATCH', severity: 'LOW', weight: 5, evidence: 'PDF text issue date=' + pdfIssueDate + '; OCR issue date=' + ocrIssueDate, explanation: 'OCR may misread dates; verify the printed value visually.', source: 'HEURISTIC' });
  const aiProvider = options.aiProvider ?? (env.AI_ANALYSIS_URL && env.AI_ANALYSIS_API_KEY ? new HttpAiAnalysisProvider() : undefined);
  let ai: { status: 'NOT_CONFIGURED'|'SKIPPED_REQUIRES_AUTHORIZATION'|'AVAILABLE'|'FAILED'; provider?: string; errorCode?: string } = { status: aiProvider || env.AI_ANALYSIS_URL ? 'SKIPPED_REQUIRES_AUTHORIZATION' : 'NOT_CONFIGURED', ...(aiProvider ? { provider: aiProvider.name } : {}) };
  if (aiProvider && options.allowExternalAi === true && inspection) {
    try { const result = await timeout(aiProvider.analyze({ metadata, structure, text: text.slice(0, 20_000), credentialFields }), env.AI_ANALYSIS_TIMEOUT_MS + 1000, 'AI analysis timed out'); anomalies.push(...result.anomalies.map(item => ({ ...item, source: 'AI' as const, weight: Math.min(8, { LOW: 2, MEDIUM: 5, HIGH: 8 }[item.severity]) }))); ai = { status: 'AVAILABLE', provider: aiProvider.name }; }
    catch { ai = { status: 'FAILED', provider: aiProvider.name, errorCode: 'AI_ANALYSIS_FAILED' }; }
  }
  const risk = calculateFraudRisk(anomalies);
  return { analysisStatus: inspection ? 'COMPLETE' : 'PARTIAL', analysisSources: { document: inspection ? 'PDF_PARSE_AND_HEURISTICS' : 'HEURISTIC_FALLBACK', textExtraction: text ? effectiveTextSource : 'UNAVAILABLE', ocr, ai, duplicateCheck }, metadata, structure, extractedText: text.slice(0, 20_000), credentialFields, anomalies, ...risk, explanation: 'This explainable score summarizes indicators and optional AI suggestions; it is not a forgery determination.', ...(parserFailure ? { parserFailure } : {}) };
}
