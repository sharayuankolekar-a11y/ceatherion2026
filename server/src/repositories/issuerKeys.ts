import { randomUUID } from 'node:crypto';
import { supabase } from '../config/supabase.js';
import { env } from '../config/env.js';

export interface IssuerKeyRecord { keyId: string; issuerId: string; publicKey: string; status: 'ACTIVE'|'REVOKED'|'DISABLED'; createdAt: string; createdBy?: string; revokedAt?: string }
export interface IssuerKeyRepository {
  register(input: Omit<IssuerKeyRecord, 'createdAt'|'status'>): Promise<IssuerKeyRecord>;
  get(keyId: string): Promise<IssuerKeyRecord | undefined>;
  getActiveForIssuer(issuerId: string): Promise<IssuerKeyRecord | undefined>;
  revoke(keyId: string, issuerId: string): Promise<boolean>;
  rotate(issuerId: string, input: Omit<IssuerKeyRecord, 'createdAt'|'status'|'issuerId'>): Promise<IssuerKeyRecord>;
}

export class MemoryIssuerKeyRepository implements IssuerKeyRepository {
  private rows = new Map<string, IssuerKeyRecord>();
  async register(input: Omit<IssuerKeyRecord, 'createdAt'|'status'>) {
    if (this.rows.has(input.keyId)) throw new Error('Issuer key ID already exists');
    const record = { ...input, status: 'ACTIVE' as const, createdAt: new Date().toISOString() }; this.rows.set(record.keyId, record); return record;
  }
  async get(keyId: string) { return this.rows.get(keyId); }
  async getActiveForIssuer(issuerId: string) { return [...this.rows.values()].find(k => k.issuerId === issuerId && k.status === 'ACTIVE'); }
  async revoke(keyId: string, issuerId: string) { const key = this.rows.get(keyId); if (!key || key.issuerId !== issuerId || key.status !== 'ACTIVE') return false; this.rows.set(keyId, { ...key, status: 'REVOKED', revokedAt: new Date().toISOString() }); return true; }
  async rotate(issuerId: string, input: Omit<IssuerKeyRecord, 'createdAt'|'status'|'issuerId'>) {
    for (const key of this.rows.values()) if (key.issuerId === issuerId && key.status === 'ACTIVE') await this.revoke(key.keyId, issuerId);
    return this.register({ ...input, issuerId });
  }
}

export class SupabaseIssuerKeyRepository implements IssuerKeyRepository {
  async register(input: Omit<IssuerKeyRecord, 'createdAt'|'status'>) {
    if (!supabase) throw new Error('Supabase is not configured');
    const record = { ...input, status: 'ACTIVE' as const, createdAt: new Date().toISOString() };
    const { error } = await supabase.from('issuer_keys').insert({ id: record.keyId, issuer_id: record.issuerId, public_key: record.publicKey, algorithm: 'Ed25519', status: record.status, created_at: record.createdAt, ...(record.createdBy ? { created_by: record.createdBy } : {}) });
    if (error) throw new Error(`Issuer key registration failed: ${error.message}`); return record;
  }
  async get(keyId: string) {
    if (!supabase) throw new Error('Supabase is not configured');
    const { data, error } = await supabase.from('issuer_keys').select('id,issuer_id,public_key,status,created_at,revoked_at').eq('id', keyId).maybeSingle();
    if (error) throw new Error('Issuer key lookup failed'); return data ? { keyId: data.id, issuerId: data.issuer_id, publicKey: data.public_key, status: data.status, createdAt: data.created_at, revokedAt: data.revoked_at ?? undefined } as IssuerKeyRecord : undefined;
  }
  async getActiveForIssuer(issuerId: string) {
    if (!supabase) throw new Error('Supabase is not configured');
    const { data, error } = await supabase.from('issuer_keys').select('id,issuer_id,public_key,status,created_at,revoked_at').eq('issuer_id', issuerId).eq('status', 'ACTIVE').order('created_at', { ascending: false }).limit(1).maybeSingle();
    if (error) throw new Error('Issuer active key lookup failed'); return data ? { keyId: data.id, issuerId: data.issuer_id, publicKey: data.public_key, status: data.status, createdAt: data.created_at, revokedAt: data.revoked_at ?? undefined } as IssuerKeyRecord : undefined;
  }
  async revoke(keyId: string, issuerId: string) {
    if (!supabase) throw new Error('Supabase is not configured');
    const { data, error } = await supabase.from('issuer_keys').update({ status: 'REVOKED', revoked_at: new Date().toISOString() }).eq('id', keyId).eq('issuer_id', issuerId).eq('status', 'ACTIVE').select('id').maybeSingle();
    if (error) throw new Error('Issuer key revocation failed'); return Boolean(data);
  }
  async rotate(issuerId: string, input: Omit<IssuerKeyRecord, 'createdAt'|'status'|'issuerId'>) {
    if (!supabase) throw new Error('Supabase is not configured');
    const { data, error } = await supabase.rpc('rotate_issuer_key', { p_key_id: input.keyId, p_issuer_id: issuerId, p_public_key: input.publicKey, p_created_by: input.createdBy ?? null });
    if (error) throw new Error(`Atomic issuer key rotation failed: ${error.message}`);
    const row = Array.isArray(data) ? data[0] : data;
    if (!row) throw new Error('Issuer key rotation returned no active key');
    return { keyId: row.id, issuerId: row.issuer_id, publicKey: row.public_key, status: row.status, createdAt: row.created_at } as IssuerKeyRecord;
  }
}

export const issuerKeyRepository: IssuerKeyRepository = (supabase || env.NODE_ENV === 'production') ? new SupabaseIssuerKeyRepository() : new MemoryIssuerKeyRepository();

export function newKeyId() { return randomUUID(); }
