import { describe, expect, it, vi } from 'vitest';

vi.mock('../src/config/supabase.js', () => ({ supabase: null }));

import { MemoryOrganizationRepository } from '../src/repositories/organizations.js';
import { listAuthorizedIssuerOrganizations, resolveIssuerAuthorization, IssuerAuthorizationError } from '../src/services/authorization/issuerOrganizations.js';
import { certificateRepository } from '../src/repositories/certificates.js';

const profileId = '11111111-1111-4111-8111-111111111111';
const orgA = '22222222-2222-4222-8222-222222222222';
const orgB = '33333333-3333-4333-8333-333333333333';
const orgForged = '44444444-4444-4444-8444-444444444444';
const studentId = '55555555-5555-4555-8555-555555555555';
const certId = '66666666-6666-4666-8666-666666666666';

function repository(options: { status?: string; approval?: string; memberships?: Array<{ organizationId: string; status?: string; role?: string }> } = {}) {
  const repo = new MemoryOrganizationRepository();
  const ids = options.memberships?.map(m => m.organizationId) ?? [orgA];
  for (const id of new Set(ids)) repo.seedOrganization({ id, status: options.status ?? 'ACTIVE', approvalStatus: options.approval ?? 'APPROVED' });
  for (const membership of options.memberships ?? [{ organizationId: orgA }]) repo.seedMembership({ profileId, organizationId: membership.organizationId, status: membership.status ?? 'ACTIVE', role: membership.role ?? 'ADMIN' });
  return repo;
}

describe('organization-based issuer authorization', () => {
  it.each(['REGISTER_KEY','ROTATE_KEY','SIGN','REVOKE_CERTIFICATE','REISSUE'] as const)('allows active authorized member to perform %s', async operation => {
    const auth = await resolveIssuerAuthorization(profileId, operation, undefined, repository());
    expect(auth.organization.id).toBe(orgA); expect(auth.actorId).toBe(profileId);
  });
  it('rejects a member of another organization and rejects client-forged organization selection', async () => {
    const repo = repository();
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', orgForged, repo)).rejects.toMatchObject({ statusCode: 403 });
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', orgA, repository({ memberships: [{ organizationId: orgB }] }))).rejects.toMatchObject({ statusCode: 403 });
  });
  it('rejects inactive memberships', async () => {
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', undefined, repository({ memberships: [{ organizationId: orgA, status: 'INACTIVE' }] }))).rejects.toMatchObject({ statusCode: 403 });
  });
  it('rejects profiles with no organization membership', async () => {
    const repo = new MemoryOrganizationRepository(); repo.seedOrganization({ id: orgA, status: 'ACTIVE', approvalStatus: 'APPROVED' });
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', undefined, repo)).rejects.toMatchObject({ statusCode: 403 });
  });
  it('rejects unapproved and inactive organizations', async () => {
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', undefined, repository({ approval: 'PENDING' }))).rejects.toMatchObject({ statusCode: 403 });
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', undefined, repository({ status: 'SUSPENDED' }))).rejects.toMatchObject({ statusCode: 403 });
  });
  it('restricts ISSUER membership to signing and read operations', async () => {
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', undefined, repository({ memberships: [{ organizationId: orgA, role: 'ISSUER' }] }))).resolves.toMatchObject({ organization: { id: orgA } });
    await expect(resolveIssuerAuthorization(profileId, 'REGISTER_KEY', undefined, repository({ memberships: [{ organizationId: orgA, role: 'ISSUER' }] }))).rejects.toMatchObject({ statusCode: 403 });
  });
  it('requires explicit selection for multiple organizations and validates it', async () => {
    const repo = repository({ memberships: [{ organizationId: orgA }, { organizationId: orgB }] });
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', undefined, repo)).rejects.toBeInstanceOf(IssuerAuthorizationError);
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', orgB, repo)).resolves.toMatchObject({ organization: { id: orgB } });
    await expect(listAuthorizedIssuerOrganizations(profileId, undefined, repo)).rejects.toMatchObject({ statusCode: 400 });
  });
  it('keeps authenticated profile ID as audit actor identity', async () => {
    const auth = await resolveIssuerAuthorization(profileId, 'SIGN', undefined, repository());
    expect(auth).toMatchObject({ actorId: profileId, organization: { id: orgA } });
  });
  it('assigns organization issuer ID and authenticated profile creator when first signed, and rejects reassignment', async () => {
    const certificate = { id: certId, ownerId: studentId, storageKey: 'new.pdf', sha256: 'a'.repeat(64), status: 'ACTIVE' as const, createdAt: new Date().toISOString() };
    await certificateRepository.create(certificate);
    const issued = await certificateRepository.assignIssuer(certificate.id, orgA, profileId);
    expect(issued).toMatchObject({ issuerId: orgA, createdBy: profileId });
    expect(await certificateRepository.assignIssuer(certificate.id, orgB, profileId)).toBeUndefined();
  });
  it('fails closed when membership storage cannot be read', async () => {
    const repo = { listMemberships: async () => { throw new Error('db down'); }, getOrganization: async () => undefined };
    await expect(resolveIssuerAuthorization(profileId, 'SIGN', undefined, repo)).rejects.toMatchObject({ statusCode: 503 });
  });
});
