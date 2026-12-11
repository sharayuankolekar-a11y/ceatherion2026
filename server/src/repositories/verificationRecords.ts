import { randomUUID } from 'node:crypto';
import { supabase } from '../config/supabase.js';
import { env } from '../config/env.js';

export interface VerificationRecordInput { certificateId: string; actorId: string; result: Record<string, unknown> }
export interface PersistedVerificationRecord { id: string; certificateId: string; actorId: string; result: Record<string, unknown>; createdAt: string }
export interface VerificationRecordRepository {
  record(input: VerificationRecordInput): Promise<void>;
  getLatestByCertificate(certificateId: string): Promise<PersistedVerificationRecord | undefined>;
  listByCertificate(certificateId: string): Promise<PersistedVerificationRecord[]>;
}
type InsertVerification = (row: { id: string; certificate_id: string; actor_id: string; result: Record<string, unknown>; created_at: string }) => Promise<{ error: { message?: string } | null }>;

const insertSupabaseRecord: InsertVerification = async row => {
  if (!supabase) throw new Error('Supabase is not configured');
  const { error } = await supabase.from('verification_records').insert(row);
  return { error };
};

export class SupabaseVerificationRecordRepository implements VerificationRecordRepository {
  constructor(private readonly insert: InsertVerification = insertSupabaseRecord) {}
  async record(input: VerificationRecordInput) {
    const { error } = await this.insert({ id: randomUUID(), certificate_id: input.certificateId, actor_id: input.actorId, result: input.result, created_at: new Date().toISOString() });
    if (error) throw new Error(`Verification record persistence failed: ${error.message ?? 'unknown database error'}`);
  }
  async getLatestByCertificate(certificateId: string): Promise<PersistedVerificationRecord | undefined> {
    if (!supabase) throw new Error('Supabase is not configured');
    const { data, error } = await supabase
      .from('verification_records')
      .select('id,certificate_id,actor_id,result,created_at')
      .eq('certificate_id', certificateId)
      .order('created_at', { ascending: false })
      .limit(1)
      .maybeSingle();
    if (error) throw new Error('Verification record lookup failed');
    return data
      ? { id: data.id, certificateId: data.certificate_id, actorId: data.actor_id, result: data.result as Record<string, unknown>, createdAt: data.created_at }
      : undefined;
  }
  async listByCertificate(certificateId: string): Promise<PersistedVerificationRecord[]> {
    if (!supabase) throw new Error('Supabase is not configured');
    const { data, error } = await supabase
      .from('verification_records')
      .select('id,certificate_id,actor_id,result,created_at')
      .eq('certificate_id', certificateId)
      .order('created_at', { ascending: false })
      .limit(20);
    if (error) throw new Error('Verification record listing failed');
    return (data ?? []).map(row => ({
      id: row.id,
      certificateId: row.certificate_id,
      actorId: row.actor_id,
      result: row.result as Record<string, unknown>,
      createdAt: row.created_at,
    }));
  }
}

export class MemoryVerificationRecordRepository implements VerificationRecordRepository {
  readonly rows: Array<PersistedVerificationRecord> = [];
  async record(input: VerificationRecordInput) {
    this.rows.push({ id: randomUUID(), ...input, createdAt: new Date().toISOString() });
  }
  async getLatestByCertificate(certificateId: string) {
    return [...this.rows].reverse().find(r => r.certificateId === certificateId);
  }
  async listByCertificate(certificateId: string) {
    return [...this.rows].reverse().filter(r => r.certificateId === certificateId);
  }
}

export const verificationRecordRepository: VerificationRecordRepository = (supabase || env.NODE_ENV === 'production')
  ? new SupabaseVerificationRecordRepository()
  : new MemoryVerificationRecordRepository();
