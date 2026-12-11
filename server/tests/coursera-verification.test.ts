import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import type { AddressInfo } from 'node:net';
import { app } from '../src/app.js';
import { MemoryShareRepository } from '../src/repositories/shares.js';
import { canonicalCertificate, generateIssuerKeyPair, signCertificateRecord } from '../src/services/signatures/ed25519.js';
import { runCompleteCertificateVerification } from '../src/services/verification/verifyCertificate.js';
import { compareLuminanceBuffers, comparePdfPixelsWithTrustedOriginal } from '../src/services/forensics/pixelComparison.js';
import { redactVerificationReportForShare } from '../src/services/verification/redactReport.js';
import type { PdfParserAdapter } from '../src/services/fraud-detection/analyze.js';
import type { Certificate } from '../src/types/index.js';

function makeMinimalPdf(text: string): Buffer {
  const escaped = text.replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
  const stream = `BT /F1 12 Tf 72 720 Td (${escaped}) Tj ET`;
  const pdf = `%PDF-1.4
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj
3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >> endobj
4 0 obj << /Length ${stream.length} >>
stream
${stream}
endstream
endobj
xref
0 5
0000000000 65535 f 
0000000009 00000 n 
0000000058 00000 n 
0000000115 00000 n 
0000000192 00000 n 
trailer << /Size 5 /Root 1 0 R >>
startxref
290
%%EOF`;
  return Buffer.from(pdf, 'latin1');
}

function makeTextParser(text: string): PdfParserAdapter {
  return {
    async inspect() {
      return {
        metadata: { Producer: 'Coursera PDF Generator', Creator: 'Coursera' },
        pageCount: 1,
        pageInfo: [{ pageNumber: 1, width: 612, height: 792 }],
        text,
        textSource: 'PDF_PARSE',
        images: [],
      };
    },
  };
}

const publicDnsLookup = async () => [{ address: '104.18.10.10', family: 4 }];

const officialCourseraHtml = (name: string, course: string, id: string) => `
<!doctype html>
<html>
  <head>
    <title>${course} | Coursera</title>
    <meta property="og:title" content="${course} | Coursera" />
  </head>
  <body>
    <p>${name}'s account is verified. Coursera certifies their successful completion of ${course}</p>
    <p>Certificate ID: ${id}</p>
  </body>
</html>
`;

describe('CERTISHIELD Coursera & Cybersecurity Verification Pipeline', () => {
  it('TEST 1: Genuine Coursera certificate matching official record returns VERIFIED', async () => {
    const pdf = makeMinimalPdf('Suhas Pai has successfully completed Java Programming');
    const parser = makeTextParser(
      'Student Name: Suhas Pai\nCourse: Java Programming\nCertificate ID: 123\nVerify at https://www.coursera.org/verify/123'
    );
    const mockFetch: typeof fetch = async () =>
      new Response(officialCourseraHtml('Suhas Pai', 'Java Programming', '123'), {
        status: 200,
        headers: { 'content-type': 'text/html' },
      });

    const report = await runCompleteCertificateVerification('cert-1', pdf, {
      parser,
      adapterOptions: { fetchFn: mockFetch, dnsLookup: publicDnsLookup },
    });

    expect(report.finalStatus).toBe('VERIFIED');
    expect(report.comparison.overallStatus).toBe('MATCH');
    expect(report.comparison.fields.find(f => f.field === 'holderName')?.status).toBe('MATCH');
    expect(report.comparison.fields.find(f => f.field === 'courseName')?.status).toBe('MATCH');
    expect(report.comparison.fields.find(f => f.field === 'certificateId')?.status).toBe('MATCH');
  });

  it('TEST 2: Modified name (Suhas Pai -> Rahul) with matching ID and URL returns SUSPICIOUS', async () => {
    const pdf = makeMinimalPdf('Rahul has successfully completed Java Programming');
    const parser = makeTextParser(
      'Student Name: Rahul\nCourse: Java Programming\nCertificate ID: 123\nVerify at https://www.coursera.org/verify/123'
    );
    const mockFetch: typeof fetch = async () =>
      new Response(officialCourseraHtml('Suhas Pai', 'Java Programming', '123'), {
        status: 200,
        headers: { 'content-type': 'text/html' },
      });

    const report = await runCompleteCertificateVerification('cert-2', pdf, {
      parser,
      adapterOptions: { fetchFn: mockFetch, dnsLookup: publicDnsLookup },
    });

    expect(report.finalStatus).toBe('SUSPICIOUS');
    expect(report.comparison.overallStatus).toBe('MISMATCH');
    expect(report.comparison.fields.find(f => f.field === 'certificateId')?.status).toBe('MATCH');
    expect(report.comparison.fields.find(f => f.field === 'courseName')?.status).toBe('MATCH');
    expect(report.comparison.fields.find(f => f.field === 'holderName')?.status).toBe('MISMATCH');
    expect(report.finalExplanation).toContain('does not match');
  });

  it('TEST 3: Unavailable/blocked Coursera page returns INCONCLUSIVE; copied real URL with mismatch returns SUSPICIOUS', async () => {
    const pdf = makeMinimalPdf('Aarav Sharma Java Programming');
    const parser = makeTextParser(
      'Student Name: Aarav Sharma\nCourse: Java Programming\nCertificate ID: FAKE999\nhttps://www.coursera.org/verify/FAKE999'
    );
    const blockedFetch: typeof fetch = async () =>
      new Response('<html><body>Verify you are human</body></html>', { status: 403 });

    const inconclusive = await runCompleteCertificateVerification('cert-3a', pdf, {
      parser,
      adapterOptions: { fetchFn: blockedFetch, dnsLookup: publicDnsLookup },
    });
    expect(inconclusive.finalStatus).toBe('INCONCLUSIVE');
    expect(inconclusive.officialVerification.retrievalStatus).toBe('BLOCKED_OR_ANTI_BOT');

    const realUrlFetch: typeof fetch = async () =>
      new Response(officialCourseraHtml('Suhas Pai', 'Java Programming', 'REAL123'), { status: 200 });
    const copiedParser = makeTextParser(
      'Student Name: Aarav Sharma\nCourse: Java Programming\nCertificate ID: REAL123\nhttps://www.coursera.org/verify/REAL123'
    );
    const suspicious = await runCompleteCertificateVerification('cert-3b', pdf, {
      parser: copiedParser,
      adapterOptions: { fetchFn: realUrlFetch, dnsLookup: publicDnsLookup },
    });
    expect(suspicious.finalStatus).toBe('SUSPICIOUS');
  });

  it('TEST 4: Unapproved, non-HTTPS, private-IP, or SSRF redirect URLs are safely rejected', async () => {
    const pdf = makeMinimalPdf('Certificate');
    let fetchCalled = false;
    const guardFetch: typeof fetch = async () => {
      fetchCalled = true;
      return new Response('', { status: 200 });
    };

    const evilParser = makeTextParser(
      'Student Name: Test User\nhttps://evil.attacker.example/verify/123'
    );
    const evilReport = await runCompleteCertificateVerification('cert-4a', pdf, {
      parser: evilParser,
      adapterOptions: { fetchFn: guardFetch, dnsLookup: publicDnsLookup },
    });
    expect(fetchCalled).toBe(false);
    expect(evilReport.officialVerification.retrievalStatus).toBe('URL_REJECTED');
    expect(evilReport.finalStatus).toBe('SUSPICIOUS');

    // SSRF redirect from Coursera to AWS metadata IP
    const redirectFetch: typeof fetch = async () =>
      new Response(null, {
        status: 302,
        headers: { location: 'https://169.254.169.254/latest/meta-data/' },
      });
    const courseraParser = makeTextParser(
      'Student Name: Test User\nhttps://www.coursera.org/verify/ABC123'
    );
    const ssrfReport = await runCompleteCertificateVerification('cert-4b', pdf, {
      parser: courseraParser,
      adapterOptions: { fetchFn: redirectFetch, dnsLookup: publicDnsLookup },
    });
    expect(ssrfReport.officialVerification.retrievalStatus).toBe('URL_REJECTED');
    expect(ssrfReport.finalStatus).toBe('SUSPICIOUS');
  });

  it('TEST 5: Certificate with no verification URL and no signature returns INCONCLUSIVE', async () => {
    const pdf = makeMinimalPdf('Student Name: Priya Nair Course: Cloud Basics');
    const parser = makeTextParser('Student Name: Priya Nair\nCourse: Cloud Basics');

    const report = await runCompleteCertificateVerification('cert-5', pdf, { parser });
    expect(report.finalStatus).toBe('INCONCLUSIVE');
    expect(report.officialVerification.retrievalStatus).toBe('NO_VERIFICATION_URL');
    expect(report.digitalSignature.status).toBe('UNSIGNED');
  });

  it('TEST 6: Recruiter sharing authorization isolates access per recruiter and student', async () => {
    const studentA = '11111111-1111-4111-8111-111111111111';
    const recruiterA = '22222222-2222-4222-8222-222222222222';
    const recruiterB = '55555555-5555-4555-8555-555555555555';
    const certId = '33333333-3333-4333-8333-333333333333';
    const repo = new MemoryShareRepository();

    await repo.grant({
      certificateId: certId,
      ownerId: studentA,
      recruiterId: recruiterA,
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    });

    const allowedList = await repo.listActiveForRecruiter(recruiterA);
    expect(allowedList.some(s => s.certificateId === certId)).toBe(true);

    const deniedList = await repo.listActiveForRecruiter(recruiterB);
    expect(deniedList.some(s => s.certificateId === certId)).toBe(false);

    // Unauthenticated request in production mode is rejected
    const origEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    const srv = app.listen(0);
    try {
      const port = (srv.address() as AddressInfo).port;
      const unauthRes = await fetch(`http://127.0.0.1:${port}/api/verification/${certId}/report`);
      expect(unauthRes.status).toBe(401);
    } finally {
      srv.close();
      process.env.NODE_ENV = origEnv;
    }
  });

  it('TEST 7: SHA-256 hash, Ed25519 signature, and pixel SSIM comparison behave strictly', async () => {
    const pdf = makeMinimalPdf('Suhas Pai Java Programming');
    const sha256 = createHash('sha256').update(pdf).digest('hex');
    const parser = makeTextParser('Student Name: Suhas Pai\nCourse: Java Programming');
    const keys = generateIssuerKeyPair();

    const cert: Certificate = {
      id: '44444444-4444-4444-8444-444444444444',
      ownerId: 'student-1',
      issuerId: 'org-1',
      storageKey: '44444444-4444-4444-8444-444444444444.pdf',
      sha256,
      status: 'ACTIVE',
      createdAt: new Date().toISOString(),
      metadata: {},
    };
    const signedPayload = {
      id: cert.id,
      sha256: cert.sha256,
      issuerId: cert.issuerId ?? null,
      ownerId: cert.ownerId,
      createdAt: cert.createdAt,
      metadata: cert.metadata ?? {},
    };
    const signature = signCertificateRecord(signedPayload, keys.privateKey);
    const payloadHash = createHash('sha256').update(canonicalCertificate(signedPayload)).digest('hex');

    // Valid signature + matching hash -> VERIFIED
    const validReport = await runCompleteCertificateVerification(cert.id, pdf, {
      certificate: cert,
      signature: {
        certificateId: cert.id,
        keyId: 'key-1',
        signature,
        signedPayload,
        signedPayloadHash: payloadHash,
        signedAt: new Date().toISOString(),
      },
      issuerKey: {
        keyId: 'key-1',
        issuerId: 'org-1',
        publicKey: keys.publicKey,
        status: 'ACTIVE',
        createdAt: new Date().toISOString(),
      },
      parser,
      trustedOriginalHash: sha256,
    });
    expect(validReport.finalStatus).toBe('VERIFIED');
    expect(validReport.digitalSignature.status).toBe('SIGNATURE_VALID');
    expect(validReport.pixelComparison.status).toBe('UNAVAILABLE');

    // Modified file bytes -> SUSPICIOUS
    const tamperedPdf = Buffer.concat([pdf, Buffer.from(' ')]);
    const tamperedReport = await runCompleteCertificateVerification(cert.id, tamperedPdf, {
      certificate: cert,
      parser,
      trustedOriginalHash: sha256,
    });
    expect(tamperedReport.finalStatus).toBe('SUSPICIOUS');
    expect(tamperedReport.sha256.integrityMatch).toBe(false);

    // Hash match alone WITHOUT signature or official URL -> INCONCLUSIVE (never VERIFIED)
    const hashOnlyReport = await runCompleteCertificateVerification(cert.id, pdf, {
      certificate: cert,
      parser,
      trustedOriginalHash: sha256,
    });
    expect(hashOnlyReport.finalStatus).toBe('INCONCLUSIVE');

    // Pixel SSIM math check: identical luminance = 1.0, altered region < 1.0 with changedRegions
    const refLum = new Float64Array(64).fill(200);
    const identical = compareLuminanceBuffers(refLum, new Float64Array(refLum), 8, 8);
    expect(identical.ssim).toBe(1);
    expect(identical.changedRegions).toHaveLength(0);

    const modifiedLum = new Float64Array(refLum);
    modifiedLum[0] = 10;
    modifiedLum[1] = 10;
    const diffed = compareLuminanceBuffers(refLum, modifiedLum, 8, 8);
    expect(diffed.ssim).toBeLessThan(1);
    expect(diffed.changedRegions.length).toBeGreaterThan(0);

    const noRefPixel = await comparePdfPixelsWithTrustedOriginal(pdf);
    expect(noRefPixel.status).toBe('UNAVAILABLE');
  });

  it('TEST 8: Server-side privacy redaction masks hidden PII fields while preserving security status', async () => {
    const pdf = makeMinimalPdf('Suhas Pai has successfully completed Java Programming');
    const parser = makeTextParser(
      'Student Name: Suhas Pai\nCourse: Java Programming\nCertificate ID: 123\nVerify at https://www.coursera.org/verify/123'
    );
    const mockFetch: typeof fetch = async () =>
      new Response(officialCourseraHtml('Suhas Pai', 'Java Programming', '123'), {
        status: 200,
        headers: { 'content-type': 'text/html' },
      });

    const report = await runCompleteCertificateVerification('cert-8', pdf, {
      parser,
      adapterOptions: { fetchFn: mockFetch, dnsLookup: publicDnsLookup },
    });
    const redacted = redactVerificationReportForShare(report, {
      showFullName: false,
      showIssuingOrganization: true,
      showDegreeTitle: true,
      showExactCgpa: true,
      showHomeAddress: false,
      showPhoneNumber: false,
    });

    expect(redacted.finalStatus).toBe('VERIFIED');
    expect(redacted.extractedDetails.holderName?.raw).toBe('[REDACTED BY CANDIDATE]');
    expect(redacted.officialVerification.officialRecord?.holderName).toBe('[REDACTED BY CANDIDATE]');
    expect(redacted.extractedDetails.courseName?.raw).toBe('Java Programming');
  });

  it('TEST 9: Helmet CSP allows Supabase connect-src without wildcards and issuer routes enforce auth instead of 404', async () => {
    const origEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    const srv = app.listen(0);
    try {
      const port = (srv.address() as AddressInfo).port;
      const healthRes = await fetch(`http://127.0.0.1:${port}/api/health`);
      expect(healthRes.status).toBe(200);
      const csp = healthRes.headers.get('content-security-policy') ?? '';
      expect(csp).toContain("connect-src 'self' https://ijadlhvhqpaxebgnwhuh.supabase.co wss://ijadlhvhqpaxebgnwhuh.supabase.co");
      expect(csp).not.toContain('connect-src *');

      for (const path of [
        '/api/issuers/organization',
        '/api/issuers/certificates',
        '/api/issuers/audit',
        '/api/issuer/organization',
        '/api/issuer/certificates',
        '/api/issuer/audit',
      ]) {
        const res = await fetch(`http://127.0.0.1:${port}${path}`);
        expect(res.status).toBe(401);
      }
    } finally {
      srv.close();
      process.env.NODE_ENV = origEnv;
    }
  });

  it('TEST 10: FlateDecode stream fallback recovers text when PDF.js parser fails and matches Coursera title', async () => {
    const rawStreamText = 'BT /F1 12 Tf 72 720 Td (Suhas has successfully completed Introduction to Java) Tj ET';
    const compressed = deflateSync(Buffer.from(rawStreamText, 'latin1'));
    const flatePdf = Buffer.concat([
      Buffer.from(`%PDF-1.4\n1 0 obj << /Filter /FlateDecode /Length ${compressed.length} >>\nstream\n`, 'latin1'),
      compressed,
      Buffer.from('\nendstream\nendobj\n2 0 obj << /URI (https://coursera.org/verify/EFP1Z97T24O0) >> endobj\n%%EOF', 'latin1'),
    ]);

    const failingParser: PdfParserAdapter = {
      async inspect() {
        throw new Error('Simulated PDF.js failure');
      },
    };
    const mockFetch: typeof fetch = async () =>
      new Response(
        `<!doctype html><html><head><title>Completion Certificate for Introduction to Java | Coursera</title></head><body><p>Completed by Suhas</p><p>Certificate ID: EFP1Z97T24O0</p></body></html>`,
        { status: 200, headers: { 'content-type': 'text/html' } }
      );

    const report = await runCompleteCertificateVerification('cert-10', flatePdf, {
      parser: failingParser,
      adapterOptions: { fetchFn: mockFetch, dnsLookup: publicDnsLookup },
    });

    expect(report.extractedDetails.textSource).toBe('PDF_LITERAL_FALLBACK');
    expect(report.extractedDetails.holderName?.raw).toBe('Suhas');
    expect(report.extractedDetails.courseName?.raw).toBe('Introduction to Java');
    expect(report.finalStatus).toBe('VERIFIED');
  });

  it('TEST 11: OCR fallback extracts identity fields when PDF.js fails and no text streams exist', async () => {
    const imageOnlyPdf = Buffer.from(
      '%PDF-1.4\n1 0 obj << /URI (https://coursera.org/verify/EFP1Z97T24O0) >> endobj\n%%EOF',
      'latin1'
    );
    const failingParser: PdfParserAdapter = {
      async inspect() {
        throw new Error('Simulated PDF.js failure');
      },
    };
    const mockOcr = {
      name: 'tesseract-mock',
      async extractText() {
        return {
          text: 'Suhas has successfully completed Introduction to Java',
          confidence: 92,
        };
      },
    };
    const mockFetch: typeof fetch = async () =>
      new Response(
        `<!doctype html><html><head><title>Completion Certificate for Introduction to Java | Coursera</title></head><body><p>Completed by Suhas</p><p>Certificate ID: EFP1Z97T24O0</p></body></html>`,
        { status: 200, headers: { 'content-type': 'text/html' } }
      );

    const report = await runCompleteCertificateVerification('cert-11', imageOnlyPdf, {
      parser: failingParser,
      ocrProvider: mockOcr,
      adapterOptions: { fetchFn: mockFetch, dnsLookup: publicDnsLookup },
    });

    expect(report.extractedDetails.textSource).toBe('OCR');
    expect(report.extractedDetails.holderName?.raw).toBe('Suhas');
    expect(report.extractedDetails.courseName?.raw).toBe('Introduction to Java');
    expect(report.finalStatus).toBe('VERIFIED');
  });

  it('TEST 12: Matching certificate ID and SHA-256 without extracted holder/course stays INCONCLUSIVE', async () => {
    const emptyPdf = Buffer.from(
      '%PDF-1.4\n1 0 obj << /URI (https://coursera.org/verify/EFP1Z97T24O0) >> endobj\n%%EOF',
      'latin1'
    );
    const failingParser: PdfParserAdapter = {
      async inspect() {
        throw new Error('Simulated PDF.js failure');
      },
    };
    const mockFetch: typeof fetch = async () =>
      new Response(
        `<!doctype html><html><head><title>Completion Certificate for Introduction to Java | Coursera</title></head><body><p>Completed by Suhas</p><p>Certificate ID: EFP1Z97T24O0</p></body></html>`,
        { status: 200, headers: { 'content-type': 'text/html' } }
      );

    const report = await runCompleteCertificateVerification('cert-12', emptyPdf, {
      parser: failingParser,
      trustedOriginalHash: createHash('sha256').update(emptyPdf).digest('hex'),
      adapterOptions: { fetchFn: mockFetch, dnsLookup: publicDnsLookup },
    });

    expect(report.extractedDetails.textSource).toBe('UNAVAILABLE');
    expect(report.comparison.fields.find(f => f.field === 'certificateId')?.status).toBe('MATCH');
    expect(report.finalStatus).toBe('INCONCLUSIVE');
  });

  it('TEST 13: Real Coursera PDF layout + official HTML with date, duration, and &#x27; verifies cleanly and covers altered/missing cases', async () => {
    const realRawText = [
      'O c t 1 8 , 2 0 2 5',
      'Suhas S Pai',
      'Introduction to Java',
      'an online course authorized by LearnQuest and offered through Coursera',
      'has successfully completed',
      "LearnQuest's Instructor Network is comprised of professionals",
      'across hundreds of technology disciplines from around the',
      'world.',
      'Verify at:',
      'https://coursera.org/verify/EFP1Z97T24O0',
      'C o u r s e ra h a s c o n f i r m e d t h e i d e n t i t y o f t h i s i n d i v i d u a l a n d t h e i r',
      'p a r t i c i p a t i o n i n t h e c o u r s e .',
    ].join('\n');

    const officialHtmlWithDateAndEntities = `
      <!doctype html>
      <html>
        <head>
          <title>Completion Certificate for Introduction to Java | Coursera</title>
          <meta property="og:title" content="Completion Certificate for Introduction to Java | Coursera" />
        </head>
        <body>
          <div>Completed by Suhas S Pai October 18, 2025 11 hours (approximately) Suhas S Pai&#x27;s account is verified. Coursera certifies their successful completion of Introduction to Java</div>
          <div>Certificate ID: EFP1Z97T24O0</div>
        </body>
      </html>
    `;

    const mockFetch: typeof fetch = async () =>
      new Response(officialHtmlWithDateAndEntities, {
        status: 200,
        headers: { 'content-type': 'text/html' },
      });

    const pdf = makeMinimalPdf('Coursera Certificate');

    // 1. Genuine Coursera certificate -> VERIFIED, provider description never chosen
    const genuine = await runCompleteCertificateVerification('cert-13a', pdf, {
      parser: makeTextParser(realRawText),
      adapterOptions: { fetchFn: mockFetch, dnsLookup: publicDnsLookup },
    });
    expect(genuine.extractedDetails.holderName?.raw).toBe('Suhas S Pai');
    expect(genuine.extractedDetails.courseName?.raw).toBe('Introduction to Java');
    expect(genuine.extractedDetails.certificateId?.raw).toBe('EFP1Z97T24O0');
    expect(genuine.officialVerification.officialRecord?.holderName).toBe('Suhas S Pai');
    expect(genuine.officialVerification.officialRecord?.courseName).toBe('Introduction to Java');
    expect(genuine.finalStatus).toBe('VERIFIED');

    // 2. Altered holder name -> SUSPICIOUS
    const alteredHolder = await runCompleteCertificateVerification('cert-13b', pdf, {
      parser: makeTextParser(realRawText.replace('Suhas S Pai', 'Rahul Verma')),
      adapterOptions: { fetchFn: mockFetch, dnsLookup: publicDnsLookup },
    });
    expect(alteredHolder.finalStatus).toBe('SUSPICIOUS');
    expect(alteredHolder.comparison.fields.find(f => f.field === 'holderName')?.status).toBe('MISMATCH');

    // 3. Altered course name -> SUSPICIOUS
    const alteredCourse = await runCompleteCertificateVerification('cert-13c', pdf, {
      parser: makeTextParser(realRawText.replace('Introduction to Java', 'Python for Everybody')),
      adapterOptions: { fetchFn: mockFetch, dnsLookup: publicDnsLookup },
    });
    expect(alteredCourse.finalStatus).toBe('SUSPICIOUS');
    expect(alteredCourse.comparison.fields.find(f => f.field === 'courseName')?.status).toBe('MISMATCH');

    // 4. Correct ID & course, missing holder name -> INCONCLUSIVE (and provider bio never becomes holderName)
    const missingHolder = await runCompleteCertificateVerification('cert-13d', pdf, {
      parser: makeTextParser(realRawText.replace('Suhas S Pai\n', '')),
      adapterOptions: { fetchFn: mockFetch, dnsLookup: publicDnsLookup },
    });
    expect(missingHolder.extractedDetails.holderName).toBeNull();
    expect(missingHolder.finalStatus).toBe('INCONCLUSIVE');

    // 5. Correct ID & holder, missing course name -> INCONCLUSIVE (and provider bio never becomes courseName)
    const missingCourse = await runCompleteCertificateVerification('cert-13e', pdf, {
      parser: makeTextParser(
        [
          'O c t 1 8 , 2 0 2 5',
          'Suhas S Pai',
          'has successfully completed',
          "LearnQuest's Instructor Network is comprised of professionals",
          'https://coursera.org/verify/EFP1Z97T24O0',
        ].join('\n')
      ),
      adapterOptions: { fetchFn: mockFetch, dnsLookup: publicDnsLookup },
    });
    expect(missingCourse.extractedDetails.courseName).toBeNull();
    expect(missingCourse.finalStatus).toBe('INCONCLUSIVE');
  });

  it('TEST 14: Isolates official Coursera courseName from ratings, skills, and footer content', async () => {
    const realRawText = [
      'O c t 1 8 , 2 0 2 5',
      'Suhas S Pai',
      'Introduction to Java',
      'an online course authorized by LearnQuest and offered through Coursera',
      'has successfully completed',
      'Verify at:',
      'https://coursera.org/verify/EFP1Z97T24O0',
    ].join('\n');

    const fullPageCourseraHtml = `
      <!doctype html>
      <html>
        <head><title>Coursera</title></head>
        <body>
          <div>Completed by Suhas S Pai October 18, 2025 11 hours (approximately) Suhas S Pai&#x27;s account is verified. Coursera certifies their successful completion of Introduction to Java Introduction to Java LearnQuest 4.6 (2,260 ratings) | 136,708 already enrolled Enroll for Free What you will learn Describe the Java product offerings. Skills you will gain Category: Object Oriented Programming (OOP) Coursera Footer © 2026 Coursera Inc. All rights reserved.</div>
        </body>
      </html>
    `;

    const mockFetch: typeof fetch = async () =>
      new Response(fullPageCourseraHtml, { status: 200, headers: { 'content-type': 'text/html' } });
    const pdf = makeMinimalPdf('Coursera Certificate');

    const genuine = await runCompleteCertificateVerification('cert-14a', pdf, {
      parser: makeTextParser(realRawText),
      adapterOptions: { fetchFn: mockFetch, dnsLookup: publicDnsLookup },
    });
    expect(genuine.officialVerification.officialRecord?.holderName).toBe('Suhas S Pai');
    expect(genuine.officialVerification.officialRecord?.courseName).toBe('Introduction to Java');
    expect(genuine.finalStatus).toBe('VERIFIED');

    const alteredCourse = await runCompleteCertificateVerification('cert-14b', pdf, {
      parser: makeTextParser(realRawText.replace('Introduction to Java', 'Advanced Rust')),
      adapterOptions: { fetchFn: mockFetch, dnsLookup: publicDnsLookup },
    });
    expect(alteredCourse.finalStatus).toBe('SUSPICIOUS');

    // Ambiguous / bloat-only course section with no title meta -> courseName is null -> INCONCLUSIVE
    const ambiguousHtml = `
      <!doctype html>
      <html>
        <head><title>Coursera</title></head>
        <body>
          <div>Completed by Suhas S Pai October 18, 2025 Suhas S Pai&#x27;s account is verified. Coursera certifies their successful completion of LearnQuest 4.6 (2,260 ratings) | 136,708 already enrolled Enroll for Free What you will learn Coursera Footer</div>
        </body>
      </html>
    `;
    const ambiguousFetch: typeof fetch = async () =>
      new Response(ambiguousHtml, { status: 200, headers: { 'content-type': 'text/html' } });
    const ambiguous = await runCompleteCertificateVerification('cert-14c', pdf, {
      parser: makeTextParser(realRawText),
      adapterOptions: { fetchFn: ambiguousFetch, dnsLookup: publicDnsLookup },
    });
    expect(ambiguous.officialVerification.officialRecord?.courseName).toBeNull();
    expect(ambiguous.finalStatus).toBe('INCONCLUSIVE');
  });
});
