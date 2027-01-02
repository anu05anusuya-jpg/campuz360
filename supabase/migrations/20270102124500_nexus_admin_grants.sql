-- AUT-05: Separate Campuz Admin permission grants, single-use bootstrap state, and atomic RPCs.
-- All direct DML is revoked from authenticated; mutations flow exclusively through audited RPCs.

create table public.admin_permission_grants (
  id uuid primary key default gen_random_uuid(),
  grantor_id uuid references public.profiles (id) on delete set null,
  grantee_id uuid not null references public.profiles (id) on delete cascade,
  capability text not null check (
    capability in (
      'manage_admins',
      'manage_users',
      'assign_roles',
      'manage_organisation',
      'view_security_audit'
    )
  ),
  campus_scope text check (campus_scope is null or char_length(btrim(campus_scope)) between 1 and 80),
  status text not null default 'active' check (status in ('active', 'revoked')),
  valid_from timestamptz not null default now(),
  valid_to timestamptz,
  reason text not null check (char_length(btrim(reason)) between 5 and 500),
  revoked_by uuid references public.profiles (id) on delete set null,
  revoked_at timestamptz,
  revoke_reason text,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint admin_grants_valid_window check (valid_to is null or valid_to > valid_from)
);

create unique index idx_admin_grants_active_unique
  on public.admin_permission_grants (grantee_id, capability, coalesce(campus_scope, ''))
  where status = 'active';

create index idx_admin_grants_grantee_active
  on public.admin_permission_grants (grantee_id, capability)
  where status = 'active';

create table public.admin_bootstrap_state (
  id integer primary key default 1 check (id = 1),
  secret_hash text,
  completed_at timestamptz,
  bootstrapped_user_id uuid references public.profiles (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

insert into public.admin_bootstrap_state (id) values (1) on conflict (id) do nothing;

alter table public.admin_permission_grants enable row level security;
alter table public.admin_bootstrap_state enable row level security;

revoke all on table public.admin_permission_grants from public, anon, authenticated;
revoke all on table public.admin_bootstrap_state from public, anon, authenticated;
grant select on table public.admin_permission_grants to authenticated;

create or replace function public._is_admin_capability_active(
  p_user_id uuid,
  p_capability text,
  p_campus_scope text default null
)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.admin_permission_grants g
    join public.profiles pr on pr.id = g.grantee_id
    where g.grantee_id = p_user_id
      and pr.is_active = true
      and g.status = 'active'
      and g.capability = p_capability
      and g.valid_from <= now()
      and (g.valid_to is null or g.valid_to > now())
      and (g.campus_scope is null or (p_campus_scope is not null and g.campus_scope = p_campus_scope))
  );
$$;

create or replace function public.has_admin_capability(
  p_user_id uuid,
  p_capability text,
  p_campus_scope text default null
)
returns boolean
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  if p_user_id is null then
    return false;
  end if;
  if auth.uid() is not null
     and auth.uid() <> p_user_id
     and not public._is_admin_capability_active(auth.uid(), 'manage_admins', null)
     and not public._is_admin_capability_active(auth.uid(), 'view_security_audit', null) then
    return false;
  end if;
  return public._is_admin_capability_active(p_user_id, p_capability, p_campus_scope);
end;
$$;

create or replace function public.get_user_admin_capabilities(p_user_id uuid)
returns text[]
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  if p_user_id is null then
    return '{}'::text[];
  end if;
  if auth.uid() is not null
     and auth.uid() <> p_user_id
     and not public._is_admin_capability_active(auth.uid(), 'manage_admins', null)
     and not public._is_admin_capability_active(auth.uid(), 'view_security_audit', null) then
    return '{}'::text[];
  end if;
  return (
    select coalesce(array_agg(distinct g.capability order by g.capability), '{}'::text[])
    from public.admin_permission_grants g
    join public.profiles pr on pr.id = g.grantee_id
    where g.grantee_id = p_user_id
      and pr.is_active = true
      and g.status = 'active'
      and g.valid_from <= now()
      and (g.valid_to is null or g.valid_to > now())
  );
end;
$$;

create policy "admin_grants_select_own_or_privileged"
  on public.admin_permission_grants for select to authenticated
  using (
    grantee_id = auth.uid()
    or public.has_admin_capability(auth.uid(), 'manage_admins', null)
    or public.has_admin_capability(auth.uid(), 'view_security_audit', null)
  );

create or replace function public.grant_admin_capability(
  p_grantee_id uuid,
  p_capability text,
  p_reason text,
  p_campus_scope text default null,
  p_valid_from timestamptz default now(),
  p_valid_to timestamptz default null
)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v_actor uuid := auth.uid();
  v_scope text := nullif(btrim(coalesce(p_campus_scope, '')), '');
  v_reason text := btrim(coalesce(p_reason, ''));
  v_valid_from timestamptz := coalesce(p_valid_from, now());
  v_grant_id uuid;
begin
  if v_actor is null or not public._is_admin_capability_active(v_actor, 'manage_admins', null) then
    raise exception 'Global manage_admins capability is required' using errcode = '42501';
  end if;
  if p_grantee_id = v_actor then
    raise exception 'Self-grant and self-escalation are not allowed' using errcode = '42501';
  end if;
  if char_length(v_reason) < 5 or char_length(v_reason) > 500 then
    raise exception 'A reason between 5 and 500 characters is required' using errcode = '22023';
  end if;
  if p_valid_to is not null and p_valid_to <= v_valid_from then
    raise exception 'valid_to must be after valid_from' using errcode = '22023';
  end if;
  if not exists (select 1 from public.profiles where id = p_grantee_id and is_active = true) then
    raise exception 'Target account does not exist or is suspended' using errcode = '22023';
  end if;

  insert into public.admin_permission_grants (
    grantor_id, grantee_id, capability, campus_scope, valid_from, valid_to, reason, metadata
  ) values (
    v_actor, p_grantee_id, p_capability, v_scope, v_valid_from, p_valid_to, v_reason,
    jsonb_build_object('source', 'admin_ui')
  )
  returning id into v_grant_id;

  insert into public.audit_events (actor_id, target_id, action, meta)
  values (
    v_actor, p_grantee_id, 'admin.grant',
    jsonb_build_object(
      'grantId', v_grant_id,
      'capability', p_capability,
      'campusScope', v_scope,
      'validFrom', v_valid_from,
      'validTo', p_valid_to,
      'reason', v_reason
    )
  );

  return v_grant_id;
end;
$$;

create or replace function public.revoke_admin_capability(
  p_grant_id uuid,
  p_reason text
)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v_actor uuid := auth.uid();
  v_reason text := btrim(coalesce(p_reason, ''));
  v_grant public.admin_permission_grants%rowtype;
  v_remaining_admins integer;
begin
  if v_actor is null or not public._is_admin_capability_active(v_actor, 'manage_admins', null) then
    raise exception 'Global manage_admins capability is required' using errcode = '42501';
  end if;
  if char_length(v_reason) < 5 or char_length(v_reason) > 500 then
    raise exception 'A revocation reason between 5 and 500 characters is required' using errcode = '22023';
  end if;

  perform pg_advisory_xact_lock(hashtext('nexus_admin_permission_grants'));

  select * into v_grant
  from public.admin_permission_grants
  where id = p_grant_id
  for update;

  if not found then
    raise exception 'Admin grant not found' using errcode = 'P0002';
  end if;
  if v_grant.status <> 'active' then
    raise exception 'Admin grant is already revoked' using errcode = '22023';
  end if;

  if v_grant.capability = 'manage_admins' and v_grant.campus_scope is null then
    select count(distinct g.grantee_id) into v_remaining_admins
    from public.admin_permission_grants g
    join public.profiles pr on pr.id = g.grantee_id
    where g.id <> v_grant.id
      and g.status = 'active'
      and g.capability = 'manage_admins'
      and g.campus_scope is null
      and g.valid_from <= now()
      and (g.valid_to is null or g.valid_to > now())
      and pr.is_active = true;

    if v_remaining_admins = 0 then
      raise exception 'Cannot revoke the final active administrator' using errcode = 'P0001';
    end if;
  end if;

  update public.admin_permission_grants
  set status = 'revoked',
      revoked_by = v_actor,
      revoked_at = now(),
      revoke_reason = v_reason,
      updated_at = now()
  where id = p_grant_id;

  insert into public.audit_events (actor_id, target_id, action, meta)
  values (
    v_actor, v_grant.grantee_id, 'admin.revoke',
    jsonb_build_object(
      'grantId', p_grant_id,
      'capability', v_grant.capability,
      'campusScope', v_grant.campus_scope,
      'reason', v_reason
    )
  );

  return p_grant_id;
end;
$$;

create or replace function public.bootstrap_initial_admin(
  p_target_user_id uuid,
  p_secret text,
  p_reason text default 'Initial platform administrator bootstrap'
)
returns integer
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_state public.admin_bootstrap_state%rowtype;
  v_reason text := btrim(coalesce(p_reason, 'Initial platform administrator bootstrap'));
  v_capabilities text[] := array[
    'manage_admins',
    'manage_users',
    'assign_roles',
    'manage_organisation',
    'view_security_audit'
  ];
  v_cap text;
  v_inserted integer := 0;
begin
  if auth.uid() is null then
    raise exception 'Authenticated server context required' using errcode = '42501';
  end if;
  if p_secret is null or char_length(p_secret) < 16 then
    raise exception 'Invalid bootstrap secret' using errcode = '42501';
  end if;
  if char_length(v_reason) < 5 or char_length(v_reason) > 500 then
    raise exception 'A reason between 5 and 500 characters is required' using errcode = '22023';
  end if;

  perform pg_advisory_xact_lock(hashtext('nexus_admin_bootstrap'));
  perform pg_advisory_xact_lock(hashtext('nexus_admin_permission_grants'));

  select * into v_state from public.admin_bootstrap_state where id = 1 for update;
  if v_state.completed_at is not null then
    raise exception 'Bootstrap has already been completed' using errcode = 'P0001';
  end if;
  if v_state.secret_hash is null then
    raise exception 'Bootstrap is disabled or not configured' using errcode = '42501';
  end if;
  if encode(digest(convert_to(p_secret, 'utf8'), 'sha256'), 'hex') <> lower(v_state.secret_hash) then
    raise exception 'Invalid bootstrap secret' using errcode = '42501';
  end if;
  if exists (
    select 1
    from public.admin_permission_grants g
    join public.profiles pr on pr.id = g.grantee_id
    where g.status = 'active'
      and g.capability = 'manage_admins'
      and g.campus_scope is null
      and g.valid_from <= now()
      and (g.valid_to is null or g.valid_to > now())
      and pr.is_active = true
  ) then
    raise exception 'An active administrator already exists' using errcode = 'P0001';
  end if;
  if not exists (select 1 from public.profiles where id = p_target_user_id and is_active = true) then
    raise exception 'Target account does not exist or is suspended' using errcode = '22023';
  end if;

  foreach v_cap in array v_capabilities loop
    insert into public.admin_permission_grants (
      grantor_id, grantee_id, capability, campus_scope, reason, metadata
    ) values (
      null, p_target_user_id, v_cap, null, v_reason,
      jsonb_build_object('source', 'bootstrap', 'invokedBy', auth.uid())
    );
    v_inserted := v_inserted + 1;
  end loop;

  update public.admin_bootstrap_state
  set completed_at = now(),
      bootstrapped_user_id = p_target_user_id,
      secret_hash = null,
      updated_at = now()
  where id = 1;

  insert into public.audit_events (actor_id, target_id, action, meta)
  values (
    auth.uid(), p_target_user_id, 'admin.bootstrap',
    jsonb_build_object('capabilities', v_capabilities, 'reason', v_reason)
  );

  return v_inserted;
end;
$$;

create or replace function public.log_admin_security_read(
  p_resource text,
  p_meta jsonb default '{}'::jsonb
)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_actor uuid := auth.uid();
begin
  if v_actor is null or (
    not public._is_admin_capability_active(v_actor, 'manage_admins', null)
    and not public._is_admin_capability_active(v_actor, 'view_security_audit', null)
  ) then
    raise exception 'Privileged admin capability required' using errcode = '42501';
  end if;

  insert into public.audit_events (actor_id, target_id, action, meta)
  values (
    v_actor,
    null,
    'admin.security.read',
    jsonb_build_object('resource', left(coalesce(p_resource, 'unknown'), 120)) || coalesce(p_meta, '{}'::jsonb)
  );
end;
$$;

revoke execute on function public._is_admin_capability_active(uuid, text, text) from public, anon, authenticated;
revoke execute on function public.has_admin_capability(uuid, text, text) from public, anon;
revoke execute on function public.get_user_admin_capabilities(uuid) from public, anon;
revoke execute on function public.grant_admin_capability(uuid, text, text, text, timestamptz, timestamptz) from public, anon;
revoke execute on function public.revoke_admin_capability(uuid, text) from public, anon;
revoke execute on function public.bootstrap_initial_admin(uuid, text, text) from public, anon;
revoke execute on function public.log_admin_security_read(text, jsonb) from public, anon;

grant execute on function public.has_admin_capability(uuid, text, text) to authenticated;
grant execute on function public.get_user_admin_capabilities(uuid) to authenticated;
grant execute on function public.grant_admin_capability(uuid, text, text, text, timestamptz, timestamptz) to authenticated;
grant execute on function public.revoke_admin_capability(uuid, text) to authenticated;
grant execute on function public.bootstrap_initial_admin(uuid, text, text) to authenticated;
grant execute on function public.log_admin_security_read(text, jsonb) to authenticated;
