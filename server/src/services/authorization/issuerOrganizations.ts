import { env } from '../../config/env.js';
import type { Organization, OrganizationMembership, OrganizationRepository } from '../../repositories/organizations.js';
import { organizationRepository } from '../../repositories/organizations.js';

export type IssuerOperation = 'READ' | 'REGISTER_KEY' | 'ROTATE_KEY' | 'REVOKE_KEY' | 'SIGN' | 'REVOKE_CERTIFICATE' | 'REISSUE';
export interface AuthorizedIssuer { organization: Organization; membership: OrganizationMembership; actorId: string }
export class IssuerAuthorizationError extends Error {
  constructor(message: string, readonly statusCode: number) { super(message); this.name = 'IssuerAuthorizationError'; }
}

const rolePermissions: Record<string, IssuerOperation[]> = {
  OWNER: ['READ','REGISTER_KEY','ROTATE_KEY','REVOKE_KEY','SIGN','REVOKE_CERTIFICATE','REISSUE'],
  ADMIN: ['READ','REGISTER_KEY','ROTATE_KEY','REVOKE_KEY','SIGN','REVOKE_CERTIFICATE','REISSUE'],
  ISSUER: ['READ','SIGN']
};

export async function resolveIssuerAuthorization(
  actorId: string,
  operation: IssuerOperation,
  selectedOrganizationId?: string,
  repository: OrganizationRepository = organizationRepository
): Promise<AuthorizedIssuer> {
  if (!actorId) throw new IssuerAuthorizationError('Authenticated profile is required', 401);
  let memberships: OrganizationMembership[];
  try { memberships = await repository.listMemberships(actorId); }
  catch { throw new IssuerAuthorizationError('Issuer membership could not be verified', 503); }
  const active = memberships.filter(m => m.profileId === actorId && m.status === env.ORG_MEMBERSHIP_ACTIVE_VALUE);
  if (!active.length) throw new IssuerAuthorizationError('An active organization membership is required', 403);
  const organizationIds = [...new Set(active.map(m => m.organizationId))];
  if (active.length !== organizationIds.length) throw new IssuerAuthorizationError('Duplicate active memberships are ambiguous; contact an organization administrator', 403);
  if (organizationIds.length > 1 && !selectedOrganizationId) throw new IssuerAuthorizationError('organizationId or X-Organization-Id is required for multi-organization members', 400);
  const membership = selectedOrganizationId ? active.find(m => m.organizationId === selectedOrganizationId) : active[0];
  if (!membership) throw new IssuerAuthorizationError('Selected organization membership was not found or is inactive', 403);
  const permitted = rolePermissions[membership.role] ?? [];
  if (!permitted.includes(operation)) throw new IssuerAuthorizationError('Organization membership role cannot perform this issuer operation', 403);
  let organization: Organization | undefined;
  try { organization = await repository.getOrganization(membership.organizationId); }
  catch { throw new IssuerAuthorizationError('Issuer organization status could not be verified', 503); }
  if (!organization || organization.id !== membership.organizationId) throw new IssuerAuthorizationError('Issuer organization could not be verified', 403);
  if (organization.approvalStatus !== env.ORG_APPROVAL_APPROVED_VALUE || organization.status !== env.ORG_STATUS_ACTIVE_VALUE) throw new IssuerAuthorizationError('Issuer organization is not approved and active', 403);
  return { organization, membership, actorId };
}

export async function listAuthorizedIssuerOrganizations(actorId: string, selectedOrganizationId?: string, repository: OrganizationRepository = organizationRepository) {
  let memberships: OrganizationMembership[];
  try { memberships = await repository.listMemberships(actorId); }
  catch { throw new IssuerAuthorizationError('Issuer membership could not be verified', 503); }
  const activeOrgIds = [...new Set(memberships.filter(m => m.profileId === actorId && m.status === env.ORG_MEMBERSHIP_ACTIVE_VALUE).map(m => m.organizationId))];
  if (!activeOrgIds.length) throw new IssuerAuthorizationError('An active organization membership is required', 403);
  if (activeOrgIds.length > 1 && !selectedOrganizationId) throw new IssuerAuthorizationError('organizationId or X-Organization-Id is required for multi-organization members', 400);
  const selected = selectedOrganizationId ? activeOrgIds.filter(id => id === selectedOrganizationId) : activeOrgIds;
  if (selectedOrganizationId && !selected.length) throw new IssuerAuthorizationError('Selected organization membership was not found or is inactive', 403);
  const organizations: string[] = [];
  for (const id of selected) {
    const authorized = await resolveIssuerAuthorization(actorId, 'READ', id, repository);
    organizations.push(authorized.organization.id);
  }
  return organizations;
}

export function getOrganizationSelection(req: { header(name: string): string | undefined; body?: unknown; query?: Record<string, unknown> }) {
  const header = req.header('x-organization-id');
  const bodyValue = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>).organizationId : undefined;
  const queryValue = req.query?.organizationId;
  const candidates = [header, bodyValue, queryValue].filter(v => v !== undefined && v !== null && v !== '');
  if (candidates.some(value => typeof value !== 'string') || new Set(candidates).size > 1) throw new IssuerAuthorizationError('Provide one consistent organization selection', 400);
  return candidates[0] as string | undefined;
}
