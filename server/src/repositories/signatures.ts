import { randomUUID } from 'node:crypto';
import { supabase } from '../config/supabase.js';
import { env } from '../config/env.js';
export interface SignatureRecord { certificateId: string; keyId: string; signature: string; signedPayload: Record<string, unknown>; signedPayloadHash: string; signedAt: string }
export interface SignatureRepository { save(record: SignatureRecord): Promise<void>; get(certificateId: string, keyId?: string): Promise<SignatureRecord | undefined> }
export class MemorySignatureRepository implements SignatureRepository {
  private rows = new Map<string, SignatureRecord[]>();
  async save(record: SignatureRecord) { this.rows.set(record.certificateId, [...(this.rows.get(record.certificateId) ?? []), record]); }
  async get(certificateId: string, keyId?: string) { return [...(this.rows.get(certificateId) ?? [])].reverse().find(row => !keyId || row.keyId === keyId); }
}
export class SupabaseSignatureRepository implements SignatureRepository {
  async save(record: SignatureRecord) { if (!supabase) throw new Error('Supabase is not configured'); const { error } = await supabase.from('signature_records').insert({ id: randomUUID(), certificate_id: record.certificateId, issuer_key_id: record.keyId, signature: record.signature, signed_payload: record.signedPayload, signed_payload_hash: record.signedPayloadHash, created_at: record.signedAt }); if (error) throw new Error('Signature persistence failed'); }
  async get(certificateId: string, keyId?: string) { if (!supabase) throw new Error('Supabase is not configured'); let q = supabase.from('signature_records').select('certificate_id,issuer_key_id,signature,signed_payload,signed_payload_hash,created_at').eq('certificate_id', certificateId).order('created_at', { ascending: false }).limit(1); if (keyId) q = q.eq('issuer_key_id', keyId) as typeof q; const { data, error } = await q.maybeSingle(); if (error) throw new Error('Signature lookup failed'); return data ? { certificateId: data.certificate_id, keyId: data.issuer_key_id, signature: data.signature, signedPayload: data.signed_payload, signedPayloadHash: data.signed_payload_hash, signedAt: data.created_at } : undefined; }
}
export const signatureRepository: SignatureRepository = (supabase || env.NODE_ENV === 'production') ? new SupabaseSignatureRepository() : new MemorySignatureRepository();
