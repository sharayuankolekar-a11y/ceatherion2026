import { randomUUID } from 'node:crypto';
import { supabase } from '../config/supabase.js';
import { env } from '../config/env.js';
import type { DuplicateContentIndex } from '../services/fraud-detection/analyze.js';

export class MemoryDocumentContentIndex implements DuplicateContentIndex {
  private entries = new Map<string, Set<string>>();
  async findOther(fingerprint: string, certificateId: string) { return [...(this.entries.get(fingerprint) ?? [])].some(id => id !== certificateId); }
  async remember(fingerprint: string, certificateId: string) { const ids = this.entries.get(fingerprint) ?? new Set<string>(); ids.add(certificateId); this.entries.set(fingerprint, ids); }
}
export class SupabaseDocumentContentIndex implements DuplicateContentIndex {
  async findOther(fingerprint: string, certificateId: string) {
    if (!supabase) throw new Error('Supabase is not configured');
    const { data, error } = await supabase.from('document_content_fingerprints').select('certificate_id').eq('text_fingerprint', fingerprint).neq('certificate_id', certificateId).limit(1).maybeSingle();
    if (error) throw new Error('Duplicate content lookup failed'); return Boolean(data);
  }
  async remember(fingerprint: string, certificateId: string) {
    if (!supabase) throw new Error('Supabase is not configured');
    const { error } = await supabase.from('document_content_fingerprints').insert({ id: randomUUID(), certificate_id: certificateId, text_fingerprint: fingerprint, created_at: new Date().toISOString() });
    if (error && error.code !== '23505') throw new Error('Duplicate content fingerprint persistence failed');
  }
}
export const documentContentIndex: DuplicateContentIndex = (supabase || env.NODE_ENV === 'production') ? new SupabaseDocumentContentIndex() : new MemoryDocumentContentIndex();
