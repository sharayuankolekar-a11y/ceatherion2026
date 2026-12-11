import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { env } from '../../config/env.js';
import { createKeyRegistrationProof, generateIssuerKeyPair } from './ed25519.js';
import { sign as cryptoSign } from 'node:crypto';

function masterKey(): Buffer {
  const encoded = env.ISSUER_KEY_ENCRYPTION_KEY;
  if (!encoded) throw new Error('ISSUER_KEY_ENCRYPTION_KEY must be configured for the local encrypted key vault');
  const key = Buffer.from(encoded, 'base64'); if (key.length !== 32) throw new Error('ISSUER_KEY_ENCRYPTION_KEY must be a base64-encoded 32-byte key'); return key;
}
export interface PrivateKeyProvider { getPrivateKey(keyId: string): Promise<Buffer> }
/** Implement this with a KMS/HSM client whose private key never leaves the device. */
export interface IssuerSigningProvider { sign(keyId: string, canonicalPayload: Buffer): Promise<string> }
export class LocalEncryptedKeyVault implements PrivateKeyProvider {
  private directory: string;
  constructor(directory = './.keys') { this.directory = resolve(directory); }
  async create(keyId: string, issuerId: string) {
    if (env.NODE_ENV === 'production') throw new Error('Local key generation is disabled in production; use a KMS/HSM provider');
    if (!/^[a-zA-Z0-9_-]{1,100}$/.test(keyId)) throw new Error('Unsafe key ID');
    const pair = generateIssuerKeyPair(); const iv = randomBytes(12); const cipher = createCipheriv('aes-256-gcm', masterKey(), iv);
    const ciphertext = Buffer.concat([cipher.update(pair.privateKey, 'utf8'), cipher.final()]); const payload = { version: 1, algorithm: 'aes-256-gcm', iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), ciphertext: ciphertext.toString('base64') };
    await mkdir(this.directory, { recursive: true }); await writeFile(resolve(this.directory, `${keyId}.enc.json`), JSON.stringify(payload), { flag: 'wx', mode: 0o600 });
    return { keyId, publicKey: pair.publicKey, proof: createKeyRegistrationProof(keyId, issuerId, pair.privateKey) };
  }
  async getPrivateKey(keyId: string): Promise<Buffer> {
    if (env.NODE_ENV === 'production') throw new Error('Local key vault cannot be used in production');
    if (!/^[a-zA-Z0-9_-]{1,100}$/.test(keyId)) throw new Error('Unsafe key ID');
    const payload = JSON.parse(await readFile(resolve(this.directory, `${keyId}.enc.json`), 'utf8')) as { version: number; algorithm: string; iv: string; tag: string; ciphertext: string };
    if (payload.version !== 1 || payload.algorithm !== 'aes-256-gcm') throw new Error('Unsupported encrypted key format');
    const decipher = createDecipheriv('aes-256-gcm', masterKey(), Buffer.from(payload.iv, 'base64')); decipher.setAuthTag(Buffer.from(payload.tag, 'base64'));
    return Buffer.concat([decipher.update(Buffer.from(payload.ciphertext, 'base64')), decipher.final()]);
  }
}
export const privateKeyProvider: PrivateKeyProvider = new LocalEncryptedKeyVault();

export class LocalIssuerSigningProvider implements IssuerSigningProvider {
  constructor(private readonly vault: PrivateKeyProvider = privateKeyProvider) {}
  async sign(keyId: string, canonicalPayload: Buffer): Promise<string> {
    if (env.NODE_ENV === 'production') throw new Error('Production requires an injected KMS/HSM IssuerSigningProvider');
    const key = await this.vault.getPrivateKey(keyId);
    try { return cryptoSign(null, canonicalPayload, key).toString('base64'); }
    finally { key.fill(0); }
  }
}
export let issuerSigningProvider: IssuerSigningProvider = new LocalIssuerSigningProvider();
export function configureIssuerSigningProvider(provider: IssuerSigningProvider) { issuerSigningProvider = provider; }
