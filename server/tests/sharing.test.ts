import { describe, expect, it } from 'vitest';
import { MemoryShareRepository } from '../src/repositories/shares.js';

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
});
