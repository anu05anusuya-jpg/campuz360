-- AUT-05 security enforcement: replace legacy nexus.admin / nexus.audit RLS policies
-- with granular admin_permission_grants capabilities, protect the final active global
-- manage_admins holder from suspension, and guard platform_admin role assignments.
--
-- Rollout order to avoid administrator lockout:
--   1. Apply 20270102124500_nexus_admin_grants.sql and this migration.
--   2. Configure admin_bootstrap_state.secret_hash in trusted SQL Editor and run the
--      one-time POST /nexus/api/admin/bootstrap flow (or the break-glass SQL in
--      apps/nexus/docs/first-platform-admin-runbook.md) to grant the initial active admin
--      all five capabilities in public.admin_permission_grants.
--   3. Verify the initial admin can open /nexus/admin/administrators before removing
--      ADMIN_BOOTSTRAP_SECRET.

drop policy if exists "profiles_update_own" on public.profiles;
create policy "profiles_update_own"
  on public.profiles for update to authenticated
  using (
    (id = auth.uid() and is_active = true)
    or public.has_admin_capability(auth.uid(), 'manage_users', null)
  )
  with check (
    (id = auth.uid() and is_active = true)
    or public.has_admin_capability(auth.uid(), 'manage_users', null)
  );

drop policy if exists "user_roles_admin_write" on public.user_roles;
create policy "user_roles_admin_write"
  on public.user_roles for all to authenticated
  using (
    public.has_admin_capability(auth.uid(), 'assign_roles', null)
    or public.has_admin_capability(auth.uid(), 'manage_admins', null)
  )
  with check (
    public.has_admin_capability(auth.uid(), 'assign_roles', null)
    or public.has_admin_capability(auth.uid(), 'manage_admins', null)
  );

drop policy if exists "org_units_admin_write" on public.org_units;
create policy "org_units_admin_write"
  on public.org_units for all to authenticated
  using (public.has_admin_capability(auth.uid(), 'manage_organisation', null))
  with check (public.has_admin_capability(auth.uid(), 'manage_organisation', null));

drop policy if exists "org_memberships_admin_write" on public.org_memberships;
create policy "org_memberships_admin_write"
  on public.org_memberships for all to authenticated
  using (public.has_admin_capability(auth.uid(), 'manage_organisation', null))
  with check (public.has_admin_capability(auth.uid(), 'manage_organisation', null));

drop policy if exists "audit_select_privileged" on public.audit_events;
create policy "audit_select_privileged"
  on public.audit_events for select to authenticated
  using (
    public.has_admin_capability(auth.uid(), 'view_security_audit', null)
    or public.has_admin_capability(auth.uid(), 'manage_admins', null)
  );

drop policy if exists "audit_insert_admin" on public.audit_events;
create policy "audit_insert_admin"
  on public.audit_events for insert to authenticated
  with check (
    actor_id = auth.uid()
    and (
      public.has_admin_capability(auth.uid(), 'manage_users', null)
      or public.has_admin_capability(auth.uid(), 'assign_roles', null)
      or public.has_admin_capability(auth.uid(), 'manage_organisation', null)
      or public.has_admin_capability(auth.uid(), 'manage_admins', null)
    )
  );

-- Enforce manage_users and block suspending the final active global manage_admins holder.
create or replace function public.protect_profile_is_active()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_is_target_global_admin boolean;
  v_remaining_admins integer;
begin
  if new.is_active is distinct from old.is_active then
    -- Allow trusted service_role requests and direct DB/SQL editor sessions with no JWT context.
    if auth.role() = 'service_role' then
      return new;
    end if;

    if auth.uid() is null and auth.role() is null then
      return new;
    end if;

    if auth.uid() is null or not public._is_admin_capability_active(auth.uid(), 'manage_users', null) then
      raise exception 'Global manage_users capability is required to change profiles.is_active'
        using errcode = '42501';
    end if;

    if old.is_active = false and new.is_active = true and old.id = auth.uid() then
      raise exception 'Users cannot unsuspend themselves'
        using errcode = '42501';
    end if;

    if old.is_active = true and new.is_active = false then
      perform pg_advisory_xact_lock(hashtext('nexus_admin_permission_grants'));

      select exists (
        select 1
        from public.admin_permission_grants g
        where g.grantee_id = old.id
          and g.status = 'active'
          and g.capability = 'manage_admins'
          and g.campus_scope is null
          and g.valid_from <= now()
          and (g.valid_to is null or g.valid_to > now())
      ) into v_is_target_global_admin;

      if v_is_target_global_admin then
        select count(distinct g.grantee_id) into v_remaining_admins
        from public.admin_permission_grants g
        join public.profiles pr on pr.id = g.grantee_id
        where g.grantee_id <> old.id
          and g.status = 'active'
          and g.capability = 'manage_admins'
          and g.campus_scope is null
          and g.valid_from <= now()
          and (g.valid_to is null or g.valid_to > now())
          and pr.is_active = true;

        if v_remaining_admins = 0 then
          raise exception 'Cannot suspend the final active administrator'
            using errcode = 'P0001';
        end if;
      end if;
    end if;
  end if;

  return new;
end;
$$;

revoke execute on function public.protect_profile_is_active() from public, anon, authenticated;

-- Prevent assign_roles-only admins from granting, altering, or revoking platform_admin role rows.
create or replace function public.protect_platform_admin_role_assignment()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_touches_platform_admin boolean := false;
begin
  if auth.role() = 'service_role' then
    return case when tg_op = 'DELETE' then old else new end;
  end if;

  if auth.uid() is null and auth.role() is null then
    return case when tg_op = 'DELETE' then old else new end;
  end if;

  if tg_op in ('INSERT', 'UPDATE') then
    select exists (
      select 1 from public.roles where id = new.role_id and key = 'platform_admin'
    ) into v_touches_platform_admin;
  end if;

  if not v_touches_platform_admin and tg_op in ('UPDATE', 'DELETE') then
    select exists (
      select 1 from public.roles where id = old.role_id and key = 'platform_admin'
    ) into v_touches_platform_admin;
  end if;

  if v_touches_platform_admin and (
    auth.uid() is null or not public._is_admin_capability_active(auth.uid(), 'manage_admins', null)
  ) then
    raise exception 'Global manage_admins capability is required to modify platform_admin role assignments'
      using errcode = '42501';
  end if;

  return case when tg_op = 'DELETE' then old else new end;
end;
$$;

revoke execute on function public.protect_platform_admin_role_assignment() from public, anon, authenticated;

drop trigger if exists trg_protect_platform_admin_role_assignment on public.user_roles;
create trigger trg_protect_platform_admin_role_assignment
  before insert or update or delete on public.user_roles
  for each row
  execute function public.protect_platform_admin_role_assignment();
