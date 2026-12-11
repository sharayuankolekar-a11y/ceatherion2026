import { randomUUID } from 'node:crypto';
import { LocalEncryptedKeyVault } from '../src/services/signatures/keyVault.js';

const [issuerId, suppliedKeyId] = process.argv.slice(2);
if (!issuerId) throw new Error('Usage: npm run keygen -- <issuerId> [keyId]');
const keyId = suppliedKeyId ?? randomUUID();
const generated = await new LocalEncryptedKeyVault().create(keyId, issuerId);
console.log(JSON.stringify({ ...generated, registrationEndpoint: 'POST /api/issuers/register-key' }, null, 2));
