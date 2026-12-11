import { createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto';
import { issuerKeyRepository } from '../../repositories/issuerKeys.js';

export function canonicalCertificate(record: Record<string, unknown>): Buffer {
  const stable = (value: unknown): unknown => Array.isArray(value) ? value.map(stable) : value && typeof value === 'object'
    ? Object.fromEntries(Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => [k, stable(v)])) : value;
  return Buffer.from(JSON.stringify(stable(record)));
}
export function generateIssuerKeyPair() {
  const pair = generateKeyPairSync('ed25519');
  return { publicKey: pair.publicKey.export({ type: 'spki', format: 'pem' }).toString(), privateKey: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() };
}
export function signCertificateRecord(record: Record<string, unknown>, privateKey: string | Buffer | KeyObject): string {
  return sign(null, canonicalCertificate(record), privateKey).toString('base64');
}
export function verifyCertificateSignature(record: Record<string, unknown>, signature: string, publicKey: string | Buffer | KeyObject): boolean {
  try { return verify(null, canonicalCertificate(record), publicKey, Buffer.from(signature, 'base64')); } catch { return false; }
}
export function createKeyRegistrationProof(keyId: string, issuerId: string, privateKey: string | Buffer | KeyObject): string {
  return sign(null, Buffer.from(`CERTISHIELD-ISSUER-KEY-REGISTRATION\n${keyId}\n${issuerId}`), privateKey).toString('base64');
}
export function verifyKeyRegistrationProof(keyId: string, issuerId: string, publicKey: string, proof: string): boolean {
  try { if (!proof || proof.length > 2048 || createPublicKey(publicKey).asymmetricKeyType !== 'ed25519') return false; return verify(null, Buffer.from(`CERTISHIELD-ISSUER-KEY-REGISTRATION\n${keyId}\n${issuerId}`), publicKey, Buffer.from(proof, 'base64')); } catch { return false; }
}
export type TrustState = 'SIGNATURE_VALID' | 'SIGNATURE_INVALID' | 'UNSIGNED' | 'UNKNOWN_ISSUER' | 'KEY_REVOKED';
export function validateIssuerTrust(input: { signature?: string; publicKey?: string; knownIssuer: boolean; revoked?: boolean; record: Record<string, unknown> }): TrustState {
  if (!input.signature) return 'UNSIGNED';
  if (!input.knownIssuer || !input.publicKey) return 'UNKNOWN_ISSUER';
  if (input.revoked) return 'KEY_REVOKED';
  return verifyCertificateSignature(input.record, input.signature, input.publicKey) ? 'SIGNATURE_VALID' : 'SIGNATURE_INVALID';
}

export async function registerIssuerPublicKey(input: { keyId: string; issuerId: string; publicKey: string; proof: string }) {
  if (!input.publicKey.includes('BEGIN PUBLIC KEY')) throw new Error('A PEM public key is required');
  // Parse before persisting so malformed key text cannot enter the trust registry.
  const parsed = createPublicKey(input.publicKey);
  if (parsed.asymmetricKeyType !== 'ed25519') throw new Error('Only Ed25519 issuer keys are supported');
  if (!verifyKeyRegistrationProof(input.keyId, input.issuerId, input.publicKey, input.proof)) throw new Error('Issuer key proof of possession is invalid');
  return issuerKeyRepository.register({ keyId: input.keyId, issuerId: input.issuerId, publicKey: input.publicKey });
}
