import { randomUUID } from 'node:crypto';
import { mkdir, readFile, unlink, writeFile } from 'node:fs/promises';
import { resolve, sep } from 'node:path';
import { env } from '../../config/env.js';
import { supabase } from '../../config/supabase.js';

export async function uploadCertificate(data: Buffer, mime = 'application/pdf') {
  const id = randomUUID(); const key = `${id}.pdf`;
  if (supabase) { const { error } = await supabase.storage.from(env.SUPABASE_STORAGE_BUCKET).upload(key, data, { contentType: mime, upsert: false }); if (error) throw new Error(`Storage upload failed: ${error.message}`); return { storageKey: key, storage: 'supabase' as const }; }
  if (env.NODE_ENV === 'production') throw new Error('Private Supabase storage is required in production; local storage is development-only');
  const root = resolve(env.LOCAL_STORAGE_DIR); const path = resolve(root, key); if (!path.startsWith(root + sep)) throw new Error('Unsafe storage path');
  await mkdir(root, { recursive: true }); await writeFile(path, data, { flag: 'wx', mode: 0o600 }); return { storageKey: key, storage: 'local-development' as const };
}
export async function retrieveCertificate(key: string): Promise<Buffer> {
  if (!/^[0-9a-f-]+\.pdf$/i.test(key)) throw new Error('Invalid storage key');
  if (supabase) { const { data, error } = await supabase.storage.from(env.SUPABASE_STORAGE_BUCKET).download(key); if (error || !data) throw new Error('Document not found'); return Buffer.from(await data.arrayBuffer()); }
  if (env.NODE_ENV === 'production') throw new Error('Supabase storage is required in production');
  const root = resolve(env.LOCAL_STORAGE_DIR); const path = resolve(root, key); if (!path.startsWith(root + sep)) throw new Error('Unsafe storage path'); return readFile(path);
}
export async function deleteCertificate(key: string) {
  if (!/^[0-9a-f-]+\.pdf$/i.test(key)) throw new Error('Invalid storage key');
  if (supabase) { const { error } = await supabase.storage.from(env.SUPABASE_STORAGE_BUCKET).remove([key]); if (error) throw new Error('Document delete failed'); return; }
  if (env.NODE_ENV === 'production') throw new Error('Supabase storage is required in production');
  const root = resolve(env.LOCAL_STORAGE_DIR); const path = resolve(root, key); if (!path.startsWith(root + sep)) throw new Error('Unsafe storage path'); await unlink(path);
}
