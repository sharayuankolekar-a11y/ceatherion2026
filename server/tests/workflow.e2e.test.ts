import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { generateFileHash, verifyDocumentIntegrity } from '../src/services/hashing/hash.js';
import { generateIssuerKeyPair, signCertificateRecord, validateIssuerTrust } from '../src/services/signatures/ed25519.js';
import { LocalLedgerRepository } from '../src/services/blockchain/ledger.js';
import { MemoryIssuerKeyRepository } from '../src/repositories/issuerKeys.js';

describe('certificate trust workflow (service-level E2E)', () => {
  it('registers, signs, hashes, appends and detects altered and revoked records', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'certishield-workflow-'));
    try {
      const original = Buffer.from('%PDF-1.7\nfixture certificate\n%%EOF');
      const modified = Buffer.from('%PDF-1.7\naltered certificate\n%%EOF');
      const certificate = { id: 'e2e-cert-1', ownerId: 'student-1', issuerId: 'issuer-1', sha256: generateFileHash(original), createdAt: '2026-01-01T00:00:00.000Z', metadata: {} };
      const pair = generateIssuerKeyPair(); const keys = new MemoryIssuerKeyRepository();
      const key = await keys.register({ keyId: 'e2e-key-1', issuerId: certificate.issuerId, publicKey: pair.publicKey });
      const signature = signCertificateRecord(certificate, pair.privateKey);
      const ledger = new LocalLedgerRepository(join(dir, 'ledger.json'));
      await ledger.add({ certificateId: certificate.id, fingerprint: certificate.sha256, issuerRef: certificate.issuerId, eventType: 'CERTIFICATE_REGISTERED' });
      expect(verifyDocumentIntegrity(certificate.sha256, original).match).toBe(true);
      expect(verifyDocumentIntegrity(certificate.sha256, modified).match).toBe(false);
      expect(validateIssuerTrust({ signature, knownIssuer: true, publicKey: key.publicKey, record: certificate })).toBe('SIGNATURE_VALID');
      expect(await ledger.verify()).toMatchObject({ valid: true });
      await keys.revoke(key.keyId, key.issuerId);
      const revoked = await keys.get(key.keyId);
      expect(validateIssuerTrust({ signature, knownIssuer: true, publicKey: revoked?.publicKey, revoked: revoked?.status === 'REVOKED', record: certificate })).toBe('KEY_REVOKED');
      expect(await ledger.history(certificate.id)).toHaveLength(1);
    } finally { await rm(dir, { recursive: true, force: true }); }
  });
});
