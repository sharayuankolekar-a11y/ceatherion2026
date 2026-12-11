import { createHash, timingSafeEqual } from 'node:crypto';

export function generateFileHash(data: Buffer | Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}
export function compareHashes(expected: string, actual: string): boolean {
  if (!/^[a-f0-9]{64}$/i.test(expected) || !/^[a-f0-9]{64}$/i.test(actual)) return false;
  const a = Buffer.from(expected, 'hex'); const b = Buffer.from(actual, 'hex');
  return a.length === b.length && timingSafeEqual(a, b);
}
export function findDuplicateHash(hash: string, hashes: Iterable<string>): boolean {
  for (const item of hashes) if (compareHashes(hash, item)) return true;
  return false;
}
export function verifyDocumentIntegrity(reference: string, document: Buffer): { match: boolean; actualHash: string } {
  const actualHash = generateFileHash(document);
  return { match: compareHashes(reference, actualHash), actualHash };
}
