import type { Certificate } from '../types/index.js';
import { supabase } from '../config/supabase.js';

// Local adapter is explicitly development-only; production requires the agreed Supabase schema.
const local = new Map<string, Certificate>();
export const certificateRepository = {
  async create(record: Certificate): Promise<void> {
    if (supabase) { const { error } = await supabase.from('certificates').insert({ id: record.id, owner_id: record.ownerId, issuer_id: record.issuerId ?? null, ...(record.createdBy ? { created_by: record.createdBy } : {}), storage_key: record.storageKey, sha256: record.sha256, signature: record.signature ?? null, status: record.status, created_at: record.createdAt, metadata: record.metadata ?? {} }); if (error) throw new Error(`Certificate persistence failed: ${error.message}`); return; }
    if (process.env.NODE_ENV === 'production') throw new Error('Supabase database is required in production'); local.set(record.id, record);
  },
  async get(id: string): Promise<Certificate | undefined> {
    if (supabase) { const { data, error } = await supabase.from('certificates').select('*').eq('id', id).maybeSingle(); if (error) throw new Error('Certificate lookup failed'); return data ? ({ id: data.id, ownerId: data.owner_id, issuerId: data.issuer_id, createdBy: data.created_by ?? undefined, storageKey: data.storage_key, sha256: data.sha256, signature: data.signature, status: data.status, createdAt: data.created_at, metadata: data.metadata } as Certificate) : undefined; }
    if (process.env.NODE_ENV === 'production') throw new Error('Supabase database is required in production'); return local.get(id);
  },
  async assignIssuer(id: string, organizationId: string, actorId: string): Promise<Certificate | undefined> {
    if (supabase) {
      const { data, error } = await supabase.from('certificates').update({ issuer_id: organizationId, created_by: actorId }).eq('id', id).is('issuer_id', null).select('*').maybeSingle();
      if (error) throw new Error('Certificate issuer assignment failed');
      if (data) return { id: data.id, ownerId: data.owner_id, issuerId: data.issuer_id, createdBy: data.created_by ?? undefined, storageKey: data.storage_key, sha256: data.sha256, signature: data.signature, status: data.status, createdAt: data.created_at, metadata: data.metadata } as Certificate;
      const existing = await this.get(id);
      return existing?.issuerId === organizationId ? existing : undefined;
    }
    if (process.env.NODE_ENV === 'production') throw new Error('Supabase database is required in production');
    const existing = local.get(id); if (!existing || (existing.issuerId && existing.issuerId !== organizationId)) return undefined;
    const assigned = { ...existing, issuerId: organizationId, createdBy: actorId }; local.set(id, assigned); return assigned;
  },
  async list(): Promise<Certificate[]> { if (supabase) { const { data, error } = await supabase.from('certificates').select('*'); if (error) throw new Error('Certificate listing failed'); return (data ?? []).map(row => ({ id: row.id, ownerId: row.owner_id, issuerId: row.issuer_id, createdBy: row.created_by ?? undefined, storageKey: row.storage_key, sha256: row.sha256, signature: row.signature, status: row.status, createdAt: row.created_at, metadata: row.metadata } as Certificate)); } return [...local.values()]; },
  async setStatus(id: string, status: Certificate['status'], expectedStatus?: Certificate['status']): Promise<boolean> { if (supabase) { let query = supabase.from('certificates').update({ status }).eq('id', id); if (expectedStatus) query = query.eq('status', expectedStatus); const { data, error } = await query.select('id').maybeSingle(); if (error) throw new Error('Certificate status update failed'); return Boolean(data); } if (process.env.NODE_ENV === 'production') throw new Error('Supabase database is required in production'); const row = local.get(id); if (!row || (expectedStatus && row.status !== expectedStatus)) return false; local.set(id, { ...row, status }); return true; },
  async remove(id: string) { if (supabase) { const { error } = await supabase.from('certificates').delete().eq('id', id); if (error?.code === '23503') throw Object.assign(new Error('Certificate has linked historical records and cannot be deleted'), { statusCode: 409 }); if (error) throw new Error('Certificate delete failed'); } else { if (process.env.NODE_ENV === 'production') throw new Error('Supabase database is required in production'); local.delete(id); } }
};
