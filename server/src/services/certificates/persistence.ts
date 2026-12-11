import type { Certificate } from '../../types/index.js';

export interface CertificatePersistenceDependencies {
  create(record: Certificate): Promise<void>;
  get(id: string): Promise<Certificate | undefined>;
  recordHash(certificateId: string, sha256: string): Promise<void>;
  deleteStorage(storageKey: string): Promise<void>;
}

export async function persistCertificateAndHash(
  record: Certificate,
  storageKey: string,
  dependencies: CertificatePersistenceDependencies,
  persistHash = true
): Promise<void> {
  try {
    await dependencies.create(record);
  } catch (writeError) {
    // A transport failure can happen after the database committed. Only remove
    // the blob after a successful lookup proves that no certificate references it.
    let existing: Certificate | undefined;
    try { existing = await dependencies.get(record.id); }
    catch {
      throw new Error('Certificate create outcome is unknown; uploaded storage was preserved for reconciliation', { cause: writeError });
    }
    if (existing) {
      throw new Error('Certificate create may have committed; uploaded storage was preserved for reconciliation', { cause: writeError });
    }
    try { await dependencies.deleteStorage(storageKey); }
    catch (cleanupError) {
      throw new Error('Certificate was not found after create failed, but uploaded storage cleanup failed', { cause: cleanupError });
    }
    throw writeError;
  }

  if (persistHash) {
    try { await dependencies.recordHash(record.id, record.sha256); }
    catch (error) {
      // The certificate and object are valid. Keep them because the hash insert
      // may have committed despite a transport error; record() is idempotent.
      throw new Error('Certificate was saved but its hash record needs reconciliation; certificate and storage were retained', { cause: error });
    }
  }
}

export interface CertificateDeleteDependencies {
  deleteRecord(id: string): Promise<void>;
  deleteStorage(key: string): Promise<void>;
}

export async function deleteCertificateSafely(id: string, storageKey: string, dependencies: CertificateDeleteDependencies): Promise<void> {
  // Database foreign keys reject deletion when history exists. Delete the row
  // first so a rejected delete can never remove the corresponding PDF.
  await dependencies.deleteRecord(id);
  try { await dependencies.deleteStorage(storageKey); }
  catch (error) {
    throw new Error('Certificate row was deleted but its unreferenced storage object could not be removed', { cause: error });
  }
}

export interface UnanchoredCleanupDependencies {
  deleteRecord(id: string): Promise<void>;
  deleteStorage(key: string): Promise<void>;
}

export async function removeUnanchoredCertificate(id: string, storageKey: string, dependencies: UnanchoredCleanupDependencies): Promise<void> {
  // Only use before a hash, ledger, signature, share, or revocation references it.
  await dependencies.deleteRecord(id);
  await dependencies.deleteStorage(storageKey);
}
