import { randomUUID } from 'node:crypto';
import { supabase } from '../config/supabase.js';

export interface CertificateHashRepository {
  record(certificateId: string, sha256: string): Promise<void>;
}

interface HashRow { id: string; certificate_id: string; sha256: string; created_at: string }
interface HashDatabase {
  insert(row: HashRow): Promise<{ error: { code?: string; message?: string } | null }>;
  findBySha256(sha256: string): Promise<{ data: { certificate_id: string } | null; error: { message?: string } | null }>;
}

const supabaseHashDatabase: HashDatabase = {
  async insert(row) {
    if (!supabase) throw new Error('Supabase is not configured');
    const { error } = await supabase.from('certificate_hashes').insert(row);
    return { error };
  },
  async findBySha256(sha256) {
    if (!supabase) throw new Error('Supabase is not configured');
    const { data, error } = await supabase.from('certificate_hashes').select('certificate_id').eq('sha256', sha256).maybeSingle();
    return { data, error };
  }
};

export class SupabaseCertificateHashRepository implements CertificateHashRepository {
  constructor(private readonly db: HashDatabase = supabaseHashDatabase) {}

  async record(certificateId: string, sha256: string) {
    const { error } = await this.db.insert({ id: randomUUID(), certificate_id: certificateId, sha256, created_at: new Date().toISOString() });
    if (!error) return;
    if (error.code === '23505') {
      const existing = await this.db.findBySha256(sha256);
      if (!existing.error && existing.data?.certificate_id === certificateId) return;
    }
    throw new Error(`Certificate hash persistence failed: ${error.message ?? 'unknown database error'}`);
  }
}

export class MemoryCertificateHashRepository implements CertificateHashRepository {
  private readonly hashes = new Map<string, string>();
  async record(certificateId: string, sha256: string) {
    const existing = this.hashes.get(sha256);
    if (existing && existing !== certificateId) throw new Error('Certificate hash already belongs to another certificate');
    this.hashes.set(sha256, certificateId);
  }
}

export const certificateHashRepository: CertificateHashRepository = supabase
  ? new SupabaseCertificateHashRepository()
  : new MemoryCertificateHashRepository();
