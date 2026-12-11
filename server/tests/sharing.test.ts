import { describe, expect, it } from 'vitest';
import { MemoryShareRepository, SupabaseShareRepository } from '../src/repositories/shares.js';

describe('certificate sharing repository', () => {
  it('grants time-bounded access and rejects expired or revoked shares', async () => {
    const repo = new MemoryShareRepository();
    const expiresAt = new Date(Date.now() + 60_000).toISOString();
    const share = await repo.grant({ certificateId: 'cert-1', ownerId: 'student-1', recruiterId: 'recruiter-1', expiresAt });
    expect(await repo.getActive('cert-1', 'recruiter-1')).toMatchObject({ id: share.id });
    expect(await repo.getActive('cert-1', 'recruiter-1', new Date(Date.now() + 120_000))).toBeUndefined();
    expect(await repo.revoke(share.id, 'other-student')).toBe(false);
    expect(await repo.revoke(share.id, 'student-1')).toBe(true);
    expect(await repo.getActive('cert-1', 'recruiter-1')).toBeUndefined();
  });

  it('does not leave multiple grants active for one certificate and recruiter', async () => {
    const repo = new MemoryShareRepository();
    const input = { certificateId: 'cert-1', ownerId: 'student-1', recruiterId: 'recruiter-1', expiresAt: new Date(Date.now() + 60_000).toISOString() };
    const first = await repo.grant(input); const second = await repo.grant(input);
    expect(await repo.getActive('cert-1', 'recruiter-1')).toMatchObject({ id: second.id });
    expect((await repo.listOwned('cert-1', 'student-1')).find(row => row.id === first.id)?.revokedAt).toBeTruthy();
  });

  it('uses the atomic RPC for every Supabase grant and supports re-sharing without duplicate active grants', async () => {
    const rows: any[] = [];
    const rpcCalls: Array<{ name: string; args: Record<string, unknown> }> = [];
    const repo = new SupabaseShareRepository(async (name, args) => {
      rpcCalls.push({ name, args });
      const revokedAt = new Date().toISOString();
      for (const current of rows) {
        if (current.certificate_id === args.p_certificate_id && current.shared_with === args.p_shared_with && current.revoked_at === null) current.revoked_at = revokedAt;
      }
      const row = { id: args.p_id, certificate_id: args.p_certificate_id, owner_id: args.p_owner_id, shared_with: args.p_shared_with, created_at: new Date().toISOString(), expires_at: args.p_expires_at, revoked_at: null };
      rows.push(row);
      return { data: [row], error: null };
    });
    const input = { certificateId: 'cert-rpc', ownerId: 'student-rpc', recruiterId: 'recruiter-rpc', expiresAt: new Date(Date.now() + 60_000).toISOString() };
    const first = await repo.grant(input);
    const second = await repo.grant(input);
    expect(first.id).not.toBe(second.id);
    expect(rows).toHaveLength(2);
    expect(rows.filter(row => row.revoked_at === null)).toHaveLength(1);
    expect(rpcCalls).toHaveLength(2);
    expect(rpcCalls.every(call => call.name === 'grant_certificate_share')).toBe(true);
  });

  it('surfaces RPC failures and refuses an empty RPC result', async () => {
    const input = { certificateId: 'cert-rpc', ownerId: 'student-rpc', recruiterId: 'recruiter-rpc', expiresAt: new Date(Date.now() + 60_000).toISOString() };
    const failed = new SupabaseShareRepository(async () => ({ data: null, error: { message: 'database unavailable' } }));
    await expect(failed.grant(input)).rejects.toThrow('Certificate share grant failed: database unavailable');
    const empty = new SupabaseShareRepository(async () => ({ data: [], error: null }));
    await expect(empty.grant(input)).rejects.toThrow('RPC returned no share');
  });
});
