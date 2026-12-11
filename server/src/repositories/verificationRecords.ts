import { randomUUID } from 'node:crypto';
import { supabase } from '../config/supabase.js';

export interface VerificationRecordInput { certificateId: string; actorId: string; result: Record<string, unknown> }
export interface VerificationRecordRepository { record(input: VerificationRecordInput): Promise<void> }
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
}

export class MemoryVerificationRecordRepository implements VerificationRecordRepository {
  readonly rows: Array<VerificationRecordInput & { createdAt: string }> = [];
  async record(input: VerificationRecordInput) { this.rows.push({ ...input, createdAt: new Date().toISOString() }); }
}

export const verificationRecordRepository: VerificationRecordRepository = supabase
  ? new SupabaseVerificationRecordRepository()
  : new MemoryVerificationRecordRepository();
