import { describe, expect, it } from 'vitest';
import { MemoryOrganizationRepository } from '../src/repositories/organizations.js';
import { listAuthorizedIssuerOrganizations, resolveIssuerAuthorization, IssuerAuthorizationError } from '../src/services/authorization/issuerOrganizations.js';
import { certificateRepository } from '../src/repositories/certificates.js';

const profileId = 'profile-actor';
function repository(options: { status?: string; approval?: string; memberships?: Array<{ organizationId: string; status?: string; role?: string }> } = {}) {
  const repo = new MemoryOrganizationRepository();
  const ids = options.memberships?.map(m => m.organizationId) ?? ['org-a'];
  for (const id of new Set(ids)) repo.seedOrganization({ id, status: options.status ?? 'ACTIVE', approvalStatus: options.approval ?? 'APPROVED' });
  for (const membership of options.memberships ?? [{ organizationId: 'org-a' }]) repo.seedMembership({ profileId, organizationId: membership.organizationId, status: membership.status ?? 'ACTIVE', role: membership.role ?? 'ADMIN' });
  return repo;
}

describe('organization-based issuer authorization', () => {
  it.each(['REGISTER_KEY','ROTATE_KEY','SIGN','REVOKE_CERTIFICATE','REISSUE'] as const)('allows active authorized member to perform %s', async operation => {
    const auth = await resolveIssuerAuthorization(profileId, operation, undefined, repository());
    expect(auth.organization.id).toBe('org-a'); expect(auth.actorId).toBe(profileId);
  });
  it('rejects a member of another organization and rejects client-forged organization selection', async () => {
    const repo = repository();
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', 'org-forged', repo)).rejects.toMatchObject({ statusCode: 403 });
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', 'org-a', repository({ memberships: [{ organizationId: 'org-b' }] }))).rejects.toMatchObject({ statusCode: 403 });
  });
  it('rejects inactive memberships', async () => {
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', undefined, repository({ memberships: [{ organizationId: 'org-a', status: 'INACTIVE' }] }))).rejects.toMatchObject({ statusCode: 403 });
  });
  it('rejects profiles with no organization membership', async () => {
    const repo = new MemoryOrganizationRepository(); repo.seedOrganization({ id: 'org-a', status: 'ACTIVE', approvalStatus: 'APPROVED' });
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', undefined, repo)).rejects.toMatchObject({ statusCode: 403 });
  });
  it('rejects unapproved and inactive organizations', async () => {
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', undefined, repository({ approval: 'PENDING' }))).rejects.toMatchObject({ statusCode: 403 });
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', undefined, repository({ status: 'SUSPENDED' }))).rejects.toMatchObject({ statusCode: 403 });
  });
  it('restricts ISSUER membership to signing and read operations', async () => {
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', undefined, repository({ memberships: [{ organizationId: 'org-a', role: 'ISSUER' }] }))).resolves.toMatchObject({ organization: { id: 'org-a' } });
    await expect(resolveIssuerAuthorization(profileId, 'REGISTER_KEY', undefined, repository({ memberships: [{ organizationId: 'org-a', role: 'ISSUER' }] }))).rejects.toMatchObject({ statusCode: 403 });
  });
  it('requires explicit selection for multiple organizations and validates it', async () => {
    const repo = repository({ memberships: [{ organizationId: 'org-a' }, { organizationId: 'org-b' }] });
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', undefined, repo)).rejects.toBeInstanceOf(IssuerAuthorizationError);
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', 'org-b', repo)).resolves.toMatchObject({ organization: { id: 'org-b' } });
    await expect(listAuthorizedIssuerOrganizations(profileId, undefined, repo)).rejects.toMatchObject({ statusCode: 400 });
  });
  it('keeps authenticated profile ID as audit actor identity', async () => {
    const auth = await resolveIssuerAuthorization(profileId, 'SIGN', undefined, repository());
    expect(auth).toMatchObject({ actorId: profileId, organization: { id: 'org-a' } });
  });
  it('assigns organization issuer ID and authenticated profile creator when first signed, and rejects reassignment', async () => {
    const certificate = { id: `org-assignment-${Date.now()}`, ownerId: 'student-1', storageKey: 'new.pdf', sha256: 'a'.repeat(64), status: 'ACTIVE' as const, createdAt: new Date().toISOString() };
    await certificateRepository.create(certificate);
    const issued = await certificateRepository.assignIssuer(certificate.id, 'org-a', profileId);
    expect(issued).toMatchObject({ issuerId: 'org-a', createdBy: profileId });
    expect(await certificateRepository.assignIssuer(certificate.id, 'org-b', profileId)).toBeUndefined();
  });
  it('fails closed when membership storage cannot be read', async () => {
    const repo = { listMemberships: async () => { throw new Error('db down'); }, getOrganization: async () => undefined };
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', undefined, repo)).rejects.toMatchObject({ statusCode: 503 });
  });
});
