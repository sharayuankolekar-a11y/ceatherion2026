import { randomUUID } from 'node:crypto';
import { appendFile, readFile, mkdir } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import type { AuditEvent } from '../../types/index.js';
import { env } from '../../config/env.js';
import { supabase } from '../../config/supabase.js';

export async function createAuditLog(input: Omit<AuditEvent, 'eventId'|'timestamp'> & { timestamp?: string }) {
  const event: AuditEvent = { ...input, eventId: randomUUID(), timestamp: input.timestamp ?? new Date().toISOString() };
  if (supabase) { const { error } = await supabase.from('audit_logs').insert({ id: event.eventId, actor_id: event.actorId ?? null, action: event.action, target_id: event.targetId ?? null, timestamp: event.timestamp, outcome: event.outcome, metadata: event.metadata ?? {} }); if (error) throw new Error('Audit event persistence failed'); }
  else { if (env.NODE_ENV === 'production') throw new Error('Supabase audit storage is required in production'); const file = resolve(env.LOCAL_AUDIT_FILE); await mkdir(dirname(file), { recursive: true }); await appendFile(file, `${JSON.stringify(event)}\n`, { mode: 0o600 }); }
  return event;
}
export const recordSecurityEvent = createAuditLog;
export async function getAuditLogs(limit = 100): Promise<AuditEvent[]> {
  if (supabase) { const { data, error } = await supabase.from('audit_logs').select('*').order('timestamp', { ascending: false }).limit(Math.min(500, limit)); if (error) throw new Error('Audit lookup failed'); return (data ?? []).map(r => ({ eventId: r.id, actorId: r.actor_id, action: r.action, targetId: r.target_id, timestamp: r.timestamp, outcome: r.outcome, metadata: r.metadata })); }
  if (env.NODE_ENV === 'production') throw new Error('Supabase audit storage is required in production');
  try { const lines = (await readFile(resolve(env.LOCAL_AUDIT_FILE), 'utf8')).trim().split(/\r?\n/).filter(Boolean); return lines.slice(-limit).reverse().map(line => JSON.parse(line) as AuditEvent); } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return []; throw e; }
}
