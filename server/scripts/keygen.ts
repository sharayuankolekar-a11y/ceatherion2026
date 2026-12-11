import { randomUUID } from 'node:crypto';
import { LocalEncryptedKeyVault } from '../src/services/signatures/keyVault.js';

const [organizationId, suppliedKeyId] = process.argv.slice(2);
if (!organizationId) throw new Error('Usage: npm run keygen -- <organizationId> [keyId]');
const keyId = suppliedKeyId ?? randomUUID();
const generated = await new LocalEncryptedKeyVault().create(keyId, organizationId);
console.log(JSON.stringify({ ...generated, registrationEndpoint: 'POST /api/issuers/register-key' }, null, 2));
