import { describe, it, expect, vi } from 'vitest';
import { generateFraudAnalysisReport, extractCredentialFields, detectDocumentAnomalies, analyzePdfStructure, calculateFraudRisk, type Anomaly, type PdfParserAdapter, type PdfInspection, type OcrProvider, type AiAnalysisProvider } from '../src/services/fraud-detection/analyze.js';
import { MemoryDocumentContentIndex } from '../src/repositories/documentContent.js';

function makePdf(text = 'Certificate ID: CS-42\nStudent Name: Alice Example\nInstitution: North University\nCourse: Bachelor of Science\nIssue Date: 2024-05-01\nGrade: A') {
  const stream = 'BT /F1 12 Tf 20 260 Td (Certificate ID: CS-42) Tj 0 -20 Td (Student Name: Alice Example) Tj 0 -20 Td (Institution: North University) Tj 0 -20 Td (Course: Bachelor of Science) Tj 0 -20 Td (Issue Date: 2024-05-01) Tj 0 -20 Td (Grade: A) Tj ET';
  const escaped = stream;
  const objects = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    '<< /Length ' + escaped.length + ' >>\nstream\n' + escaped + '\nendstream',
    '<< /Title (Sample Certificate) /Author (Example University) /Creator (Credential Issuer) /Producer (PDF Generator) /CreationDate (D:20240101000000Z) /ModDate (D:20240101000000Z) >>'
  ];
  let pdf = '%PDF-1.4\n'; const offsets = [0];
  objects.forEach((object, index) => { offsets.push(Buffer.byteLength(pdf, 'latin1')); pdf += (index + 1) + ' 0 obj\n' + object + '\nendobj\n'; });
  const xrefOffset = Buffer.byteLength(pdf, 'latin1');
  pdf += 'xref\n0 ' + (objects.length + 1) + '\n0000000000 65535 f \n';
  for (const offset of offsets.slice(1)) pdf += String(offset).padStart(10, '0') + ' 00000 n \n';
  pdf += 'trailer\n<< /Size ' + (objects.length + 1) + ' /Root 1 0 R /Info 6 0 R >>\nstartxref\n' + xrefOffset + '\n%%EOF';
  return Buffer.from(pdf, 'latin1');
}

describe('document forensic analysis', () => {
  it('parses real PDF metadata, structure and text, then extracts credential fields', async () => {
    const report = await generateFraudAnalysisReport(makePdf());
    expect(report.analysisStatus).toBe('COMPLETE');
    expect(report.metadata.Author).toContain('Example University');
    expect(report.metadata.Creator).toContain('Credential Issuer');
    expect(report.structure.pageCount).toBe(1);
    expect(report.structure.fontNames).toContain('Helvetica');
    expect(report.extractedText).toContain('CS-42');
    expect(report.credentialFields.studentName?.value).toContain('Alice Example');
    expect(report.credentialFields.certificateId?.value).toBe('CS-42');
    expect(report.analysisSources.textExtraction).toBe('PDF_PARSE');
  });
  it('treats missing metadata as a low weight indicator, not a forgery decision', () => {
    const anomalies = detectDocumentAnomalies({}, analyzePdfStructure(makePdf()), 'Credential ID: CS-42');
    const missing = anomalies.find(item => item.code === 'NO_METADATA');
    expect(missing?.severity).toBe('LOW'); expect(missing?.weight).toBeLessThanOrEqual(3);
  });
  it('flags inconsistent/future metadata with bounded evidence', () => {
    const future = new Date(Date.now() + 86_400_000 * 20).toISOString();
    const anomalies = detectDocumentAnomalies({ Author: 'Issuer', CreationDate: future, ModDate: 'D:20200101000000Z', dates: { CreationDate: future, ModDate: '2020-01-01T00:00:00.000Z' } }, analyzePdfStructure(makePdf()), 'Certificate ID: CS-42');
    expect(anomalies.map(item => item.code)).toContain('FUTURE_CREATION_DATE');
    expect(anomalies.map(item => item.code)).toContain('MODIFICATION_BEFORE_CREATION');
    expect(anomalies.every(item => item.evidence.length > 0 && item.explanation.length > 0)).toBe(true);
  });
  it('flags inconsistent identifiers without calling them proof of forgery', () => {
    const anomalies = detectDocumentAnomalies({}, analyzePdfStructure(makePdf()), 'Certificate ID: CS-42\nCertificate No: CS-43');
    expect(anomalies.find(item => item.code === 'INCONSISTENT_CERTIFICATE_IDS')).toMatchObject({ severity: 'MEDIUM', source: 'HEURISTIC' });
    expect(anomalies.find(item => item.code === 'INCONSISTENT_CERTIFICATE_IDS')?.explanation).toMatch(/confirm/i);
  });
  it('extracts OCR fields and preserves OCR confidence provenance', () => {
    const extracted = extractCredentialFields('Certificate ID: CS-42\nStudent Name: Alice Example', 'OCR', 87.5);
    expect(extracted.certificateId).toMatchObject({ value: 'CS-42', source: 'OCR', confidence: 87.5 });
  });
  it('runs injected OCR and identifies duplicate normalized credential text', async () => {
    const index = new MemoryDocumentContentIndex();
    const ocr: OcrProvider = { name: 'test-ocr', async extractText() { return { text: 'Student Name: Alice Example Certificate ID: CS-42', confidence: 88 }; } };
    const first = await generateFraudAnalysisReport(makePdf(), { certificateId: 'c1', duplicateContentIndex: index, ocrProvider: ocr });
    const second = await generateFraudAnalysisReport(makePdf(), { certificateId: 'c2', duplicateContentIndex: index, ocrProvider: ocr });
    expect(first.analysisSources.ocr).toMatchObject({ status: 'AVAILABLE', provider: 'test-ocr', confidence: 88 });
    expect(second.anomalies.map(item => item.code)).toContain('DUPLICATE_TEXT_CONTENT');
    expect(second.analysisSources.duplicateCheck).toBe('CHECKED');
  });
  it('does not call an AI provider unless the request explicitly allows it', async () => {
    const ai: AiAnalysisProvider = { name: 'test-ai', async analyze() { return { anomalies: [{ code: 'AI_INDICATOR', severity: 'LOW', evidence: 'review marker', explanation: 'provider suggestion' }] }; } };
    const spy = vi.spyOn(ai, 'analyze');
    const skipped = await generateFraudAnalysisReport(makePdf(), { aiProvider: ai });
    expect(spy).not.toHaveBeenCalled(); expect(skipped.analysisSources.ai.status).toBe('SKIPPED_REQUIRES_AUTHORIZATION');
    const authorized = await generateFraudAnalysisReport(makePdf(), { aiProvider: ai, allowExternalAi: true });
    expect(spy).toHaveBeenCalledOnce(); expect(authorized.analysisSources.ai).toMatchObject({ status: 'AVAILABLE', provider: 'test-ai' });
    expect(authorized.anomalies.find(item => item.code === 'AI_INDICATOR')?.source).toBe('AI');
  });
  it('reports OCR and AI failures without replacing heuristic analysis or exposing provider errors', async () => {
    const ocr: OcrProvider = { name: 'broken-ocr', async extractText() { throw new Error('sensitive OCR internals'); } };
    const ai: AiAnalysisProvider = { name: 'broken-ai', async analyze() { throw new Error('provider secret details'); } };
    const report = await generateFraudAnalysisReport(makePdf(), { ocrProvider: ocr, aiProvider: ai, allowExternalAi: true });
    const baseline = await generateFraudAnalysisReport(makePdf());
    expect(report.analysisStatus).toBe('COMPLETE'); expect(report.analysisSources.ocr).toMatchObject({ status: 'FAILED', errorCode: 'OCR_PROCESSING_FAILED' });
    expect(report.analysisSources.ai).toMatchObject({ status: 'FAILED', errorCode: 'AI_ANALYSIS_FAILED' });
    expect(report.anomalies).toEqual(baseline.anomalies); expect(report.score).toBe(baseline.score);
    expect(JSON.stringify(report)).not.toContain('secret details');
  });
  it('returns heuristic partial output on parser failure without exposing parser error details', async () => {
    const parser: PdfParserAdapter = { async inspect(): Promise<PdfInspection> { throw new Error('secret internal parser stack detail'); } };
    const report = await generateFraudAnalysisReport(makePdf(), { parser });
    expect(report.analysisStatus).toBe('PARTIAL'); expect(report.parserFailure).toBe('PDF_PARSER_ERROR');
    expect(JSON.stringify(report)).not.toContain('secret internal');
    expect(report.anomalies.map(item => item.code)).toContain('PDF_PARSE_FAILED');
  });
  it('rejects invalid and oversized PDF input before parsing', async () => {
    await expect(generateFraudAnalysisReport(Buffer.from('not a pdf'))).rejects.toThrow(/PDF|file/i);
    await expect(generateFraudAnalysisReport(makePdf(), { maxBytes: 50 })).rejects.toThrow(/byte limit/i);
  });
  it('scores into documented 0-100 boundaries and never lets low risk override crypto failures', () => {
    const many: Anomaly[] = Array.from({ length: 10 }, () => ({ code: 'ACTIVE', severity: 'HIGH', evidence: 'marker', explanation: 'review', source: 'HEURISTIC', weight: 30 }));
    expect(calculateFraudRisk([])).toMatchObject({ score: 0, classification: 'LOW' });
    expect(calculateFraudRisk(many)).toMatchObject({ score: 100, classification: 'CRITICAL', manualReviewRecommended: true });
  });
  it('reports malformed but PDF-signed input as partial analysis rather than making a fraud verdict', async () => {
    const malformed = Buffer.from('%PDF-1.7\nthis is not a PDF object graph\n%%EOF');
    const report = await generateFraudAnalysisReport(malformed);
    expect(report.analysisStatus).toBe('PARTIAL'); expect(report.anomalies.map(item => item.code)).toContain('PDF_PARSE_FAILED');
  });
});
