import { describe, expect, it, vi } from 'vitest';
import { deleteCertificateSafely, persistCertificateAndHash, removeUnanchoredCertificate } from '../src/services/certificates/persistence.js';

const certificate = { id: 'cert-workflow', ownerId: 'student', storageKey: 'file.pdf', sha256: 'd'.repeat(64), status: 'ACTIVE' as const, createdAt: new Date().toISOString() };

describe('certificate persistence compensation', () => {
  it('removes an uploaded object only after a failed create is confirmed absent', async () => {
    const create = vi.fn(async () => { throw new Error('insert failed'); });
    const get = vi.fn(async () => undefined);
    const deleteStorage = vi.fn(async () => undefined);
    await expect(persistCertificateAndHash(certificate, 'file.pdf', { create, get, recordHash: vi.fn(), deleteStorage })).rejects.toThrow('insert failed');
    expect(get).toHaveBeenCalledWith(certificate.id);
    expect(deleteStorage).toHaveBeenCalledWith('file.pdf');
  });

  it('preserves storage when a failed create may have committed or cannot be checked', async () => {
    const deleteStorage = vi.fn(async () => undefined);
    await expect(persistCertificateAndHash(certificate, 'file.pdf', {
      create: async () => { throw new Error('timeout'); }, get: async () => { throw new Error('lookup timeout'); },
      recordHash: vi.fn(), deleteStorage
    })).rejects.toThrow('outcome is unknown');
    expect(deleteStorage).not.toHaveBeenCalled();
    await expect(persistCertificateAndHash(certificate, 'file.pdf', {
      create: async () => { throw new Error('timeout'); }, get: async () => certificate,
      recordHash: vi.fn(), deleteStorage
    })).rejects.toThrow('may have committed');
    expect(deleteStorage).not.toHaveBeenCalled();
  });

  it('retains a committed certificate and object if hash persistence fails', async () => {
    const deleteStorage = vi.fn(async () => undefined);
    await expect(persistCertificateAndHash(certificate, 'file.pdf', {
      create: vi.fn(async () => undefined), get: vi.fn(), recordHash: async () => { throw new Error('hash write failed'); }, deleteStorage
    })).rejects.toThrow('certificate and storage were retained');
    expect(deleteStorage).not.toHaveBeenCalled();
  });

  it('deletes the database row before the object so FK-rejected deletes preserve the PDF', async () => {
    const events: string[] = [];
    await expect(deleteCertificateSafely(certificate.id, 'file.pdf', {
      deleteRecord: async () => { events.push('row'); throw new Error('history restrict'); },
      deleteStorage: async () => { events.push('object'); }
    })).rejects.toThrow('history restrict');
    expect(events).toEqual(['row']);
  });

  it('reports an orphan cleanup failure after the database delete without claiming atomicity', async () => {
    const events: string[] = [];
    await expect(deleteCertificateSafely(certificate.id, 'file.pdf', {
      deleteRecord: async () => { events.push('row'); },
      deleteStorage: async () => { events.push('object'); throw new Error('storage unavailable'); }
    })).rejects.toThrow('row was deleted but its unreferenced storage object could not be removed');
    expect(events).toEqual(['row', 'object']);
  });

  it('removes a replacement after a compare-and-set conflict only while it has no history references', async () => {
    const events: string[] = [];
    await removeUnanchoredCertificate(certificate.id, 'file.pdf', {
      deleteRecord: async () => { events.push('row'); }, deleteStorage: async () => { events.push('object'); }
    });
    expect(events).toEqual(['row', 'object']);
  });
});
