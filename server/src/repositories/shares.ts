import { randomUUID } from 'node:crypto';
import { supabase } from '../config/supabase.js';
import { env } from '../config/env.js';

type ShareRpcArgs = { p_id: string; p_certificate_id: string; p_owner_id: string; p_shared_with: string; p_expires_at: string };
type ShareRpcCaller = (name: 'grant_certificate_share', args: ShareRpcArgs) => Promise<{ data: unknown; error: { message: string } | null }>;

export interface SharePrivacySettings {
  showFullName: boolean;
  showIssuingOrganization: boolean;
  showDegreeTitle: boolean;
  showExactCgpa: boolean;
  showHomeAddress: boolean;
  showPhoneNumber: boolean;
}

export const DEFAULT_SHARE_PRIVACY: SharePrivacySettings = {
  showFullName: true,
  showIssuingOrganization: true,
  showDegreeTitle: true,
  showExactCgpa: true,
  showHomeAddress: false,
  showPhoneNumber: false,
};

export interface CertificateShare {
  id: string; certificateId: string; ownerId: string; recruiterId: string;
  createdAt: string; expiresAt: string; revokedAt?: string;
  privacySettings?: SharePrivacySettings;
}
export interface ShareRepository {
  grant(input: Omit<CertificateShare, 'id'|'createdAt'|'revokedAt'>): Promise<CertificateShare>;
  getActive(certificateId: string, recruiterId: string, now?: Date): Promise<CertificateShare | undefined>;
  listOwned(certificateId: string, ownerId: string): Promise<CertificateShare[]>;
  listActiveForRecruiter(recruiterId: string, now?: Date): Promise<CertificateShare[]>;
  revoke(id: string, ownerId: string, now?: Date): Promise<boolean>;
}

export class MemoryShareRepository implements ShareRepository {
  private rows = new Map<string, CertificateShare>();
  async grant(input: Omit<CertificateShare, 'id'|'createdAt'|'revokedAt'>) {
    for (const row of this.rows.values()) if (row.certificateId === input.certificateId && row.recruiterId === input.recruiterId && !row.revokedAt) this.rows.set(row.id, { ...row, revokedAt: new Date().toISOString() });
    const row = { ...input, id: randomUUID(), createdAt: new Date().toISOString() }; this.rows.set(row.id, row); return row;
  }
  async getActive(certificateId: string, recruiterId: string, now = new Date()) { return [...this.rows.values()].find(r => r.certificateId === certificateId && r.recruiterId === recruiterId && !r.revokedAt && Date.parse(r.expiresAt) > now.getTime()); }
  async listOwned(certificateId: string, ownerId: string) { return [...this.rows.values()].filter(r => r.certificateId === certificateId && r.ownerId === ownerId); }
  async listActiveForRecruiter(recruiterId: string, now = new Date()) { return [...this.rows.values()].filter(r => r.recruiterId === recruiterId && !r.revokedAt && Date.parse(r.expiresAt) > now.getTime()); }
  async revoke(id: string, ownerId: string, now = new Date()) { const row = this.rows.get(id); if (!row || row.ownerId !== ownerId || row.revokedAt) return false; this.rows.set(id, { ...row, revokedAt: now.toISOString() }); return true; }
}

export class SupabaseShareRepository implements ShareRepository {
  constructor(private readonly rpcCaller?: ShareRpcCaller) {}
  private required() { if (!supabase) throw new Error('Supabase is not configured'); return supabase; }
  private map(r: any): CertificateShare { return { id: r.id, certificateId: r.certificate_id, ownerId: r.owner_id, recruiterId: r.shared_with, createdAt: r.created_at, expiresAt: r.expires_at, ...(r.revoked_at ? { revokedAt: r.revoked_at } : {}), ...(r.privacy_settings ? { privacySettings: r.privacy_settings as SharePrivacySettings } : {}) }; }
  async grant(input: Omit<CertificateShare, 'id'|'createdAt'|'revokedAt'>) {
    const privacy = input.privacySettings ?? DEFAULT_SHARE_PRIVACY;
    const rpc: ShareRpcCaller = this.rpcCaller ?? (async (name, args) => {
      const { data, error } = await this.required().rpc(name, args);
      return { data, error };
    });
    const { data, error } = await rpc('grant_certificate_share', {
      p_id: randomUUID(), p_certificate_id: input.certificateId, p_owner_id: input.ownerId,
      p_shared_with: input.recruiterId, p_expires_at: input.expiresAt
    });
    if (error) throw new Error(`Certificate share grant failed: ${error.message}`);
    const row = Array.isArray(data) ? data[0] : data;
    if (!row) throw new Error('Certificate share grant failed: RPC returned no share');
    const created = this.map(row);
    if (!this.rpcCaller && input.privacySettings) {
      await this.required().from('certificate_shares').update({ privacy_settings: privacy }).eq('id', created.id);
    }
    return { ...created, ...(input.privacySettings ? { privacySettings: privacy } : {}) };
  }
  async getActive(certificateId: string, recruiterId: string, now = new Date()) {
    const { data, error } = await this.required().from('certificate_shares').select('*').eq('certificate_id', certificateId).eq('shared_with', recruiterId).is('revoked_at', null).gt('expires_at', now.toISOString()).order('created_at', { ascending: false }).limit(1).maybeSingle();
    if (error) throw new Error('Certificate share lookup failed'); return data ? this.map(data) : undefined;
  }
  async listOwned(certificateId: string, ownerId: string) {
    const { data, error } = await this.required().from('certificate_shares').select('*').eq('certificate_id', certificateId).eq('owner_id', ownerId).order('created_at', { ascending: false }).limit(100);
    if (error) throw new Error('Certificate share listing failed'); return (data ?? []).map(row => this.map(row));
  }
  async listActiveForRecruiter(recruiterId: string, now = new Date()) {
    const { data, error } = await this.required().from('certificate_shares').select('*').eq('shared_with', recruiterId).is('revoked_at', null).gt('expires_at', now.toISOString()).order('created_at', { ascending: false }).limit(200);
    if (error) throw new Error('Recruiter share listing failed'); return (data ?? []).map(row => this.map(row));
  }
  async revoke(id: string, ownerId: string, now = new Date()) {
    const { data, error } = await this.required().from('certificate_shares').update({ revoked_at: now.toISOString() }).eq('id', id).eq('owner_id', ownerId).is('revoked_at', null).select('id').maybeSingle();
    if (error) throw new Error('Certificate share revocation failed'); return Boolean(data);
  }
}

export const shareRepository: ShareRepository = (supabase || env.NODE_ENV === 'production') ? new SupabaseShareRepository() : new MemoryShareRepository();
