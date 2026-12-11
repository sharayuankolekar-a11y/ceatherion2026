import { describe, expect, it, vi } from 'vitest';
import { SupabaseCertificateHashRepository } from '../src/repositories/certificateHashes.js';
import { SupabaseVerificationRecordRepository } from '../src/repositories/verificationRecords.js';

describe('certificate hash persistence', () => {
  it('writes the certificate ID and SHA-256 using the database schema fields', async () => {
    const insert = vi.fn(async () => ({ error: null }));
    const findBySha256 = vi.fn(async () => ({ data: null, error: null }));
    const repo = new SupabaseCertificateHashRepository({ insert, findBySha256 });
    await repo.record('cert-1', 'a'.repeat(64));
    expect(insert).toHaveBeenCalledWith(expect.objectContaining({ certificate_id: 'cert-1', sha256: 'a'.repeat(64), id: expect.any(String), created_at: expect.any(String) }));
    expect(findBySha256).not.toHaveBeenCalled();
  });

  it('treats a duplicate hash for the same certificate as an idempotent retry but rejects a different certificate', async () => {
    const insert = vi.fn(async () => ({ error: { code: '23505', message: 'duplicate hash' } }));
    let existingCertificate = 'cert-1';
    const findBySha256 = vi.fn(async () => ({ data: { certificate_id: existingCertificate }, error: null }));
    const repo = new SupabaseCertificateHashRepository({ insert, findBySha256 });
    await expect(repo.record('cert-1', 'b'.repeat(64))).resolves.toBeUndefined();
    existingCertificate = 'cert-other';
    await expect(repo.record('cert-1', 'b'.repeat(64))).rejects.toThrow('Certificate hash persistence failed');
  });

  it('fails closed when hash persistence fails', async () => {
    const repo = new SupabaseCertificateHashRepository({
      insert: async () => ({ error: { message: 'write failed' } }),
      findBySha256: async () => ({ data: null, error: null })
    });
    await expect(repo.record('cert-1', 'c'.repeat(64))).rejects.toThrow('write failed');
  });
});

describe('verification record persistence', () => {
  it('stores actor, certificate and structured verification result', async () => {
    const insert = vi.fn(async () => ({ error: null }));
    const repo = new SupabaseVerificationRecordRepository(insert);
    await repo.record({ certificateId: 'cert-2', actorId: 'student-2', result: { integrity: 'VERIFIED', reviewRequired: false } });
    expect(insert).toHaveBeenCalledWith(expect.objectContaining({
      certificate_id: 'cert-2', actor_id: 'student-2', result: { integrity: 'VERIFIED', reviewRequired: false },
      id: expect.any(String), created_at: expect.any(String)
    }));
  });

  it('surfaces failed verification record writes', async () => {
    const repo = new SupabaseVerificationRecordRepository(async () => ({ error: { message: 'write failed' } }));
    await expect(repo.record({ certificateId: 'cert-2', actorId: 'student-2', result: { integrity: 'FAILED' } })).rejects.toThrow('Verification record persistence failed');
  });
});
