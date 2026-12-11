-- Proposal only for Shravya's review. Do not apply without schema-owner approval.
-- Reconcile names/FKs to the deployed schema before executing.

alter table public.certificate_shares
  add column if not exists expires_at timestamptz,
  add column if not exists revoked_at timestamptz;

create index if not exists certificate_shares_active_lookup
  on public.certificate_shares (certificate_id, shared_with, expires_at)
  where revoked_at is null;

-- Expiry is mandatory for newly created shares. Multiple historical rows may remain,
-- but only one active grant per certificate/recruiter is permitted.
create unique index if not exists certificate_shares_one_active_pair
  on public.certificate_shares (certificate_id, shared_with)
  where revoked_at is null;

create or replace function public.grant_certificate_share(
  p_id uuid, p_certificate_id uuid, p_owner_id uuid, p_shared_with uuid, p_expires_at timestamptz
) returns setof public.certificate_shares
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if p_expires_at <= now() or p_expires_at > now() + interval '90 days' then
    raise exception 'share expiry must be within 90 days';
  end if;
  if not exists (select 1 from public.certificates c where c.id = p_certificate_id and c.owner_id = p_owner_id) then
    raise exception 'certificate owner mismatch';
  end if;
  if not exists (select 1 from public.profiles p where p.id = p_shared_with and p.role = 'RECRUITER') then
    raise exception 'share target must be a recruiter';
  end if;
  perform pg_advisory_xact_lock(hashtextextended(p_certificate_id::text || ':' || p_shared_with::text, 0));
  update public.certificate_shares set revoked_at = now()
    where certificate_id = p_certificate_id and shared_with = p_shared_with and revoked_at is null;
  return query insert into public.certificate_shares
    (id, certificate_id, owner_id, shared_with, created_at, expires_at)
    values (p_id, p_certificate_id, p_owner_id, p_shared_with, now(), p_expires_at) returning *;
end $$;

revoke all on function public.grant_certificate_share(uuid, uuid, uuid, uuid, timestamptz) from public, anon, authenticated;
grant execute on function public.grant_certificate_share(uuid, uuid, uuid, uuid, timestamptz) to service_role;

-- Key rotation must happen as one transaction; the application calls this RPC instead
-- of revoking one key and inserting another in separate requests.
create or replace function public.rotate_issuer_key(
  p_key_id text, p_issuer_id uuid, p_public_key text, p_created_by uuid
) returns setof public.issuer_keys
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  perform pg_advisory_xact_lock(hashtextextended(p_issuer_id::text, 1));
  update public.issuer_keys set status = 'REVOKED', revoked_at = now()
    where issuer_id = p_issuer_id and status = 'ACTIVE';
  return query insert into public.issuer_keys (id, issuer_id, public_key, algorithm, status, created_at, created_by)
    values (p_key_id, p_issuer_id, p_public_key, 'Ed25519', 'ACTIVE', now(), p_created_by) returning *;
end $$;

revoke all on function public.rotate_issuer_key(text, uuid, text, uuid) from public, anon, authenticated;
grant execute on function public.rotate_issuer_key(text, uuid, text, uuid) to service_role;

-- Canonical serializer matching the backend's recursively sorted JSON.stringify payload.
create or replace function public.certishield_canonical_jsonb(p_value jsonb) returns text
language plpgsql immutable strict set search_path = public, pg_temp as $$
declare result text;
begin
  case jsonb_typeof(p_value)
    when 'object' then
      select '{' || coalesce(string_agg(to_json(key)::text || ':' || public.certishield_canonical_jsonb(value), ',' order by key), '') || '}'
        into result from jsonb_each(p_value);
      return result;
    when 'array' then
      select '[' || coalesce(string_agg(public.certishield_canonical_jsonb(value), ',' order by ordinal), '') || ']'
        into result from jsonb_array_elements(p_value) with ordinality as item(value, ordinal);
      return result;
    else return p_value::text;
  end case;
end $$;

create extension if not exists pgcrypto with schema extensions;
create unique index if not exists blockchain_records_transaction_id_uq on public.blockchain_records (transaction_id);
create unique index if not exists blockchain_records_block_index_uq on public.blockchain_records (block_index);
create index if not exists blockchain_records_certificate_history on public.blockchain_records (certificate_id, block_index);

create or replace function public.append_ledger_block(p_block jsonb) returns void
language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare
  head public.blockchain_records%rowtype;
  p_index bigint := (p_block->>'block_index')::bigint;
  p_previous text := p_block->>'previous_hash';
  p_hash text := p_block->>'block_hash';
  p_certificate_id uuid := nullif(p_block->>'certificate_id', '')::uuid;
  payload jsonb;
begin
  perform pg_advisory_xact_lock(hashtextextended('certishield-ledger', 0));
  select * into head from public.blockchain_records order by block_index desc limit 1 for update;

  if not found then
    if p_index <> 0 or p_block->>'transaction_id' <> 'GENESIS' or p_block->>'id' <> '00000000-0000-0000-0000-000000000000'
      or p_certificate_id is not null or p_block->>'event_type' <> 'GENESIS'
      or p_block->>'fingerprint' <> repeat('0', 64) or p_previous <> repeat('0', 64)
      or p_block->>'issuer_id' is not null then raise exception 'invalid ledger genesis'; end if;
  else
    if p_index <> head.block_index + 1 or p_previous <> head.block_hash then raise exception 'ledger head changed'; end if;
    if p_block->>'event_type' = 'GENESIS' or p_certificate_id is null then raise exception 'invalid ledger transaction'; end if;
  end if;

  payload := jsonb_build_object(
    'index', p_index,
    'blockId', p_block->>'id',
    'transactionId', p_block->>'transaction_id',
    'certificateId', coalesce(p_certificate_id::text, 'GENESIS'),
    'certificateRef', coalesce(p_certificate_id::text, 'GENESIS'),
    'fingerprint', p_block->>'fingerprint',
    'issuerRef', p_block->'issuer_id',
    'eventType', p_block->>'event_type',
    'timestamp', p_block->>'timestamp',
    'previousHash', p_previous
  );
  if encode(digest(convert_to(public.certishield_canonical_jsonb(payload), 'UTF8'), 'sha256'), 'hex') <> p_hash then
    raise exception 'ledger block hash mismatch';
  end if;

  insert into public.blockchain_records
    (id, block_index, transaction_id, certificate_id, fingerprint, issuer_id, event_type, timestamp, previous_hash, block_hash)
  values
    ((p_block->>'id')::uuid, p_index, p_block->>'transaction_id', p_certificate_id,
     p_block->>'fingerprint', nullif(p_block->>'issuer_id', '')::uuid, p_block->>'event_type',
     (p_block->>'timestamp')::timestamptz, p_previous, p_hash);
end $$;

revoke all on function public.append_ledger_block(jsonb) from public, anon, authenticated;
grant execute on function public.append_ledger_block(jsonb) to service_role;

-- Add expiry-aware recruiter access to the existing RLS policy set. RLS must also
-- enforce certificate ownership for students and deny all client writes to ledger/audit.
alter table public.certificate_shares enable row level security;
drop policy if exists certificate_shares_recruiter_active_read on public.certificate_shares;
create policy certificate_shares_recruiter_active_read on public.certificate_shares
  for select to authenticated using (shared_with = auth.uid() and revoked_at is null and expires_at > now());

-- Production requirements not expressible safely without matching the exact deployed
-- schema: append_ledger_block(p_block jsonb), transactional certificate revocation plus
-- revocation history/ledger append, verification_records, and security-definer grants.
-- See BACKEND_DATABASE_CONTRACT.md for the required ledger serialization and validation.
