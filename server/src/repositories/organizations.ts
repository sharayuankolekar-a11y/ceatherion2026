import { supabase } from '../config/supabase.js';
import { env } from '../config/env.js';

export type OrganizationRole = 'OWNER' | 'ADMIN' | 'ISSUER' | string;
export interface Organization { id: string; status: string; approvalStatus: string }
export interface OrganizationMembership { profileId: string; organizationId: string; status: string; role: OrganizationRole }
export interface OrganizationRepository {
  listMemberships(profileId: string): Promise<OrganizationMembership[]>;
  getOrganization(id: string): Promise<Organization | undefined>;
}

export class MemoryOrganizationRepository implements OrganizationRepository {
  private organizations = new Map<string, Organization>();
  private memberships: OrganizationMembership[] = [];
  seedOrganization(value: Organization) { this.organizations.set(value.id, value); }
  seedMembership(value: OrganizationMembership) { this.memberships.push(value); }
  async listMemberships(profileId: string) { return this.memberships.filter(row => row.profileId === profileId); }
  async getOrganization(id: string) { return this.organizations.get(id); }
}

export class SupabaseOrganizationRepository implements OrganizationRepository {
  private ensureSchemaConfirmed() {
    if (!env.ISSUER_ORG_SCHEMA_CONFIRMED) throw new Error('Issuer organization schema mapping has not been confirmed; issuer operations are disabled');
    if (!supabase) throw new Error('Supabase organization repository is not configured');
    return supabase;
  }
  async listMemberships(profileId: string) {
    const db = this.ensureSchemaConfirmed();
    const columns = [env.ORG_MEMBERSHIP_ORG_COLUMN, env.ORG_MEMBERSHIP_PROFILE_COLUMN, env.ORG_MEMBERSHIP_STATUS_COLUMN, env.ORG_MEMBERSHIP_ROLE_COLUMN].join(',');
    const { data, error } = await db.from('organization_members').select(columns).eq(env.ORG_MEMBERSHIP_PROFILE_COLUMN, profileId);
    if (error) throw new Error('Organization membership lookup failed');
    const rows = (data ?? []) as unknown as Array<Record<string, unknown>>;
    return rows.map(row => ({
      profileId: String(row[env.ORG_MEMBERSHIP_PROFILE_COLUMN]),
      organizationId: String(row[env.ORG_MEMBERSHIP_ORG_COLUMN]),
      status: String(row[env.ORG_MEMBERSHIP_STATUS_COLUMN]),
      role: String(row[env.ORG_MEMBERSHIP_ROLE_COLUMN])
    }));
  }
  async getOrganization(id: string) {
    const db = this.ensureSchemaConfirmed();
    const columns = ['id', env.ORG_STATUS_COLUMN, env.ORG_APPROVAL_STATUS_COLUMN].join(',');
    const { data, error } = await db.from('organizations').select(columns).eq('id', id).maybeSingle();
    if (error) throw new Error('Issuer organization lookup failed');
    const row = data as unknown as Record<string, unknown> | null;
    return row ? { id: String(row.id), status: String(row[env.ORG_STATUS_COLUMN]), approvalStatus: String(row[env.ORG_APPROVAL_STATUS_COLUMN]) } : undefined;
  }
}

export const organizationRepository: OrganizationRepository = (supabase || env.NODE_ENV === 'production') ? new SupabaseOrganizationRepository() : new MemoryOrganizationRepository();
