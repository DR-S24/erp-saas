-- ============================================================
-- ERP SaaS - Migración 0002: endurecimiento de seguridad
-- Requiere 0001. Se ejecuta completa en una transacción:
-- si algo falla, no se aplica nada.
-- No borra tablas ni filas. Reemplaza políticas, permisos y funciones.
-- ============================================================
begin;

-- 1. Privilegios por defecto para objetos futuros: nada implícito
alter default privileges in schema public revoke all on tables from anon, authenticated;
alter default privileges in schema public revoke all on sequences from anon, authenticated;
alter default privileges in schema public revoke execute on functions from anon, authenticated;
alter default privileges revoke execute on functions from public;

-- Esquema no expuesto por la API, para funciones internas
create schema if not exists private;
revoke all on schema private from public, anon, service_role;
revoke create on schema private from authenticated;
revoke create on schema public from public, anon, authenticated;
grant usage on schema private to authenticated;

-- Límites TÉCNICOS de la plataforma (antiabuso). No son límites
-- comerciales: esos pertenecen a plans.limits.
create table if not exists private.platform_limits (
  key text primary key,
  value integer not null check (value >= 1),
  description text,
  updated_at timestamptz not null default now()
);
alter table private.platform_limits enable row level security;
revoke all on private.platform_limits from public, anon, authenticated, service_role;
insert into private.platform_limits (key, value, description)
values ('max_organizations_per_user', 5, 'Tope técnico antiabuso, no comercial')
on conflict (key) do nothing;

comment on column public.subscriptions.status is
  'PENDIENTE antes de facturar: el valor por defecto trial no refleja el período inicial de 30 días, que es PAGADO.';

-- ------------------------------------------------------------
-- 2. Invitaciones con consentimiento
-- ------------------------------------------------------------
create table if not exists public.organization_invitations (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  email text not null check (email = lower(trim(email))),
  role text not null check (role in ('admin', 'manager', 'seller', 'viewer')),
  status text not null default 'pending'
    check (status in ('pending', 'accepted', 'revoked')),
  invited_by uuid not null references auth.users(id) on delete cascade,
  token_hash text not null unique,  -- nunca se guarda el código en claro
  expires_at timestamptz not null default now() + interval '7 days',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create unique index if not exists uq_invitation_pending
  on public.organization_invitations(organization_id, email) where status = 'pending';
alter table public.organization_invitations enable row level security;
drop trigger if exists set_updated_at on public.organization_invitations;
create trigger set_updated_at before update on public.organization_invitations
  for each row execute procedure public.set_updated_at();

-- ------------------------------------------------------------
-- 3. Funciones de autorización
-- Una empresa suspendida o cerrada deja de autorizar operaciones.
-- ------------------------------------------------------------
create or replace function public.is_org_member(p_organization_id uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.organization_members m
    join public.organizations o on o.id = m.organization_id
    where m.organization_id = p_organization_id
      and m.user_id = (select auth.uid())
      and m.status = 'active'
      and o.status = 'active'
  );
$$;

create or replace function public.has_org_role(p_organization_id uuid, p_allowed_roles text[])
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.organization_members m
    join public.organizations o on o.id = m.organization_id
    where m.organization_id = p_organization_id
      and m.user_id = (select auth.uid())
      and m.status = 'active'
      and o.status = 'active'
      and m.role = any(p_allowed_roles)
  );
$$;

-- Membresía activa sin importar el estado de la empresa
-- (para ver que está suspendida y regularizar la suscripción).
create or replace function private.has_membership(p_org uuid, p_roles text[])
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.organization_members m
    where m.organization_id = p_org
      and m.user_id = (select auth.uid())
      and m.status = 'active'
      and (p_roles is null or m.role = any(p_roles))
  );
$$;

-- Jerarquía: owner gestiona todo menos otros owners;
-- admin gestiona solo manager, seller y viewer.
create or replace function private.can_manage_role(p_actor text, p_target text)
returns boolean language sql immutable set search_path = '' as $$
  select coalesce(
    (p_actor = 'owner' and p_target in ('admin', 'manager', 'seller', 'viewer'))
    or (p_actor = 'admin' and p_target in ('manager', 'seller', 'viewer')),
    false);
$$;

-- ORDEN DE BLOQUEOS (obligatorio en toda función nueva):
--   1) organizations  2) organization_invitations  3) organization_members
-- FOR NO KEY UPDATE serializa la gestión y los cambios de estado sin frenar
-- las inserciones que solo referencian la empresa por clave foránea.

-- Autoriza, bloquea la empresa y VUELVE a comprobar con datos actuales
create or replace function private.lock_manager(p_org uuid)
returns text language plpgsql security definer set search_path = '' as $$
declare v_status text; v_role text;
begin
  -- Filtro previo: un extraño no puede bloquear empresas ajenas
  if not public.has_org_role(p_org, array['owner', 'admin']) then
    raise exception 'No autorizado.' using errcode = '42501';
  end if;
  select status into v_status from public.organizations
   where id = p_org for no key update;
  -- Mientras se esperaba el bloqueo pudo cambiar el estado o el rol
  select role into v_role from public.organization_members
   where organization_id = p_org and user_id = auth.uid() and status = 'active';
  if v_status is distinct from 'active' or v_role is null
     or v_role not in ('owner', 'admin') then
    raise exception 'No autorizado.' using errcode = '42501';
  end if;
  return v_role;
end;
$$;

create or replace function private.require_manager(p_org uuid, p_target_role text)
returns text language plpgsql security definer set search_path = '' as $$
declare v_role text := private.lock_manager(p_org);
begin
  if not private.can_manage_role(v_role, p_target_role) then
    raise exception 'Tu rol no permite gestionar ese rol.' using errcode = '42501';
  end if;
  return v_role;
end;
$$;

-- ------------------------------------------------------------
-- 4. Protecciones que aplican incluso a service_role
-- ------------------------------------------------------------
create or replace function private.guard_organization()
returns trigger language plpgsql set search_path = '' as $$
begin
  if new.id <> old.id or new.created_by <> old.created_by
     or new.created_at <> old.created_at then
    raise exception 'Columna protegida en organizations.' using errcode = '23514';
  end if;
  if new.timezone <> old.timezone and not exists (
       select 1 from pg_catalog.pg_timezone_names where name = new.timezone) then
    raise exception 'Zona horaria no válida.' using errcode = '23514';
  end if;
  return new;
end;
$$;

create or replace function private.guard_member()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if tg_op = 'UPDATE' then
    if new.id <> old.id or new.organization_id <> old.organization_id
       or new.user_id <> old.user_id or new.created_at <> old.created_at then
      raise exception 'No se puede reasignar una membresía.' using errcode = '23514';
    end if;
  end if;

  if tg_op = 'UPDATE' then
    if new.role = 'owner' and new.status = 'active' then return new; end if;
  end if;
  if old.role = 'owner' and old.status = 'active' then
    -- Si la empresa se está eliminando, la fila ya no existe y no se bloquea
    perform 1 from public.organizations where id = old.organization_id for no key update;
    if found and not exists (
         select 1 from public.organization_members m
         where m.organization_id = old.organization_id and m.id <> old.id
           and m.role = 'owner' and m.status = 'active') then
      raise exception 'La empresa debe conservar al menos un propietario activo.'
        using errcode = '23514';
    end if;
  end if;

  if tg_op = 'DELETE' then return old; end if;
  return new;
end;
$$;

create or replace function private.forbid_org_change()
returns trigger language plpgsql set search_path = '' as $$
begin
  if new.organization_id <> old.organization_id then
    raise exception 'organization_id no se puede modificar.' using errcode = '23514';
  end if;
  return new;
end;
$$;

-- Auditoría inmutable. Solo se permite que una FK quede en NULL
-- cuando el registro referenciado ya fue eliminado.
create or replace function private.protect_audit()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if tg_op = 'UPDATE' then
    if (to_jsonb(new) - 'organization_id' - 'actor_user_id')
         = (to_jsonb(old) - 'organization_id' - 'actor_user_id')
       and (new.organization_id is not distinct from old.organization_id
            or (new.organization_id is null and not exists (
                 select 1 from public.organizations where id = old.organization_id)))
       and (new.actor_user_id is not distinct from old.actor_user_id
            or (new.actor_user_id is null and not exists (
                 select 1 from auth.users where id = old.actor_user_id))) then
      return new;
    end if;
  end if;
  raise exception 'Los registros de auditoría son inmutables.' using errcode = '42501';
end;
$$;

drop trigger if exists guard_organization on public.organizations;
create trigger guard_organization before update on public.organizations
  for each row execute procedure private.guard_organization();
drop trigger if exists guard_member on public.organization_members;
create trigger guard_member before update or delete on public.organization_members
  for each row execute procedure private.guard_member();
drop trigger if exists forbid_org_change on public.organization_settings;
create trigger forbid_org_change before update on public.organization_settings
  for each row execute procedure private.forbid_org_change();
drop trigger if exists forbid_org_change on public.subscriptions;
create trigger forbid_org_change before update on public.subscriptions
  for each row execute procedure private.forbid_org_change();
drop trigger if exists protect_audit on public.audit_logs;
create trigger protect_audit before update or delete on public.audit_logs
  for each row execute procedure private.protect_audit();
drop trigger if exists protect_audit_truncate on public.audit_logs;
create trigger protect_audit_truncate before truncate on public.audit_logs
  for each statement execute procedure private.protect_audit();

-- ------------------------------------------------------------
-- 5. Auditoría automática de cambios críticos
-- ------------------------------------------------------------
create or replace function private.audit_change()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  v_old jsonb := '{}';
  v_new jsonb := '{}';
  v_row jsonb;
  v_org uuid;
  v_changes jsonb;
begin
  if tg_op <> 'INSERT' then v_old := to_jsonb(old); end if;
  if tg_op <> 'DELETE' then v_new := to_jsonb(new); end if;
  v_row := case when tg_op = 'DELETE' then v_old else v_new end;

  select jsonb_object_agg(k, jsonb_build_object('old', v_old -> k, 'new', v_new -> k))
    into v_changes
    from jsonb_object_keys(v_row) as k
   where k not in ('updated_at', 'email', 'token_hash')
     and (v_old -> k) is distinct from (v_new -> k);
  if v_changes is null then return null; end if;

  -- En la configuración se registran las claves cambiadas, no los valores
  if tg_table_name = 'organization_settings' then
    select jsonb_build_object('changed_keys', coalesce(jsonb_agg(k), '[]'::jsonb))
      into v_changes
      from (select jsonb_object_keys(coalesce(v_old -> 'settings', '{}')) as k
            union select jsonb_object_keys(coalesce(v_new -> 'settings', '{}'))) s
     where (v_old -> 'settings' -> k) is distinct from (v_new -> 'settings' -> k);
  end if;

  v_org := case when tg_table_name = 'organizations'
                then v_row ->> 'id' else v_row ->> 'organization_id' end;

  insert into public.audit_logs
    (organization_id, actor_user_id, action, entity_type, entity_id, metadata)
  values (
    (select id from public.organizations where id = v_org),
    auth.uid(),
    tg_table_name || '.' || lower(tg_op),
    tg_table_name,
    coalesce(v_row ->> 'id', v_org::text),
    jsonb_build_object('user_id', v_row -> 'user_id', 'changes', v_changes));
  return null;
end;
$$;

do $$
declare r record;
begin
  for r in select * from (values
    ('organizations', 'update'),
    ('organization_members', 'insert or update or delete'),
    ('organization_settings', 'update'),
    ('subscriptions', 'insert or update or delete'),
    ('organization_invitations', 'insert or update')
  ) as v(t, ev)
  loop
    execute format('drop trigger if exists audit_change on public.%I', r.t);
    execute format('create trigger audit_change after %s on public.%I
                    for each row execute procedure private.audit_change()', r.ev, r.t);
  end loop;
end;
$$;

-- ------------------------------------------------------------
-- 6. Creación de empresas (misma firma que en 0001)
-- ------------------------------------------------------------
create or replace function public.create_organization(p_name text, p_industry text default null)
returns uuid language plpgsql security definer set search_path = '' as $$
declare
  v_user uuid := auth.uid();
  v_name text := trim(coalesce(p_name, ''));
  v_industry text := nullif(trim(coalesce(p_industry, '')), '');
  v_slug text;
  v_org uuid;
begin
  if v_user is null or coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false) then
    raise exception 'Debes iniciar sesión con una cuenta.' using errcode = '42501';
  end if;
  if length(v_name) = 0 or length(v_name) > 120 or length(coalesce(v_industry, '')) > 80 then
    raise exception 'Nombre (1-120) o rubro (máx. 80) no válido.' using errcode = '23514';
  end if;

  -- Tope técnico antiabuso, configurable desde el backend
  perform pg_advisory_xact_lock(hashtextextended(v_user::text, 0));
  if (select count(*) from public.organizations where created_by = v_user)
     >= coalesce((select value from private.platform_limits
                  where key = 'max_organizations_per_user'), 5) then
    raise exception 'Alcanzaste el máximo de empresas por cuenta.' using errcode = '23514';
  end if;

  v_slug := translate(lower(v_name), 'áàäâéèëêíìïîóòöôúùüûñÁÀÄÂÉÈËÊÍÌÏÎÓÒÖÔÚÙÜÛÑ',
                                     'aaaaeeeeiiiioooouuuunaaaaeeeeiiiioooouuuun');
  v_slug := trim(both '-' from left(regexp_replace(v_slug, '[^a-z0-9]+', '-', 'g'), 50));
  if v_slug = '' then v_slug := 'empresa'; end if;
  v_slug := v_slug || '-' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 8);

  insert into public.organizations (name, slug, industry, created_by)
  values (v_name, v_slug, v_industry, v_user) returning id into v_org;
  insert into public.organization_members (organization_id, user_id, role, status, joined_at)
  values (v_org, v_user, 'owner', 'active', now());
  insert into public.organization_settings (organization_id) values (v_org);
  insert into public.audit_logs (organization_id, actor_user_id, action, entity_type, entity_id)
  values (v_org, v_user, 'organization.created', 'organization', v_org::text);
  return v_org;
end;
$$;

-- Solo backend (service_role) o SQL Editor. El panel de superadministrador
-- deberá llamarla desde el servidor, nunca desde el navegador.
create or replace function public.set_max_organizations_per_user(p_limit integer)
returns void language plpgsql security definer set search_path = '' as $$
declare v_old integer;
begin
  if p_limit is null or p_limit < 1 then
    raise exception 'El límite debe ser 1 o más.' using errcode = '23514';
  end if;
  select value into v_old from private.platform_limits
   where key = 'max_organizations_per_user' for update;
  update private.platform_limits set value = p_limit, updated_at = now()
   where key = 'max_organizations_per_user';
  insert into public.audit_logs (actor_user_id, action, entity_type, entity_id, metadata)
  values (auth.uid(), 'platform.limit_changed', 'platform_limit', 'max_organizations_per_user',
          jsonb_build_object('old', v_old, 'new', p_limit));
end;
$$;

-- ------------------------------------------------------------
-- 7. Gestión de miembros (única vía desde el cliente)
-- ------------------------------------------------------------
create or replace function public.invite_member(p_org uuid, p_email text, p_role text)
returns text language plpgsql security definer set search_path = '' as $$
declare
  v_email text := lower(trim(coalesce(p_email, '')));
  v_actor text;
  v_prev text;
  v_code text := replace(gen_random_uuid()::text, '-', '');
begin
  v_actor := private.require_manager(p_org, p_role);
  if v_email !~ '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$' or length(v_email) > 254 then
    raise exception 'Correo no válido.' using errcode = '23514';
  end if;
  select role into v_prev from public.organization_invitations
   where organization_id = p_org and email = v_email and status = 'pending'
   for update;
  if v_prev is not null and not private.can_manage_role(v_actor, v_prev) then
    raise exception 'Existe una invitación que no puedes modificar.' using errcode = '42501';
  end if;
  insert into public.organization_invitations
    (organization_id, email, role, invited_by, token_hash)
  values (p_org, v_email, p_role, auth.uid(),
          encode(sha256(convert_to(v_code, 'UTF8')), 'hex'))
  on conflict (organization_id, email) where status = 'pending'
  do update set role = excluded.role, invited_by = excluded.invited_by,
                expires_at = excluded.expires_at, token_hash = excluded.token_hash;
  return v_code;  -- se muestra una sola vez; quien invita lo entrega
end;
$$;

create or replace function public.revoke_invitation(p_invitation uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare
  v public.organization_invitations;
  v_org uuid;
  v_actor text;
begin
  -- Sin bloqueo solo se lee organization_id, que no cambia
  select organization_id into v_org from public.organization_invitations
   where id = p_invitation;
  if v_org is null or not public.has_org_role(v_org, array['owner', 'admin']) then
    raise exception 'Invitación no disponible.' using errcode = '42501';
  end if;
  v_actor := private.lock_manager(v_org);
  -- Rol y estado se leen ya con ambos bloqueos
  select * into v from public.organization_invitations
   where id = p_invitation and organization_id = v_org for update;
  if v.id is null or v.status <> 'pending' then
    raise exception 'Invitación no disponible.' using errcode = '42501';
  end if;
  if not private.can_manage_role(v_actor, v.role) then
    raise exception 'Tu rol no permite gestionar ese rol.' using errcode = '42501';
  end if;
  update public.organization_invitations set status = 'revoked' where id = v.id;
end;
$$;

create or replace function public.my_pending_invitations()
returns table (id uuid, organization_id uuid, organization_name text,
               role text, expires_at timestamptz)
language sql stable security definer set search_path = '' as $$
  select i.id, i.organization_id, o.name, i.role, i.expires_at
  from public.organization_invitations i
  join public.organizations o on o.id = i.organization_id and o.status = 'active'
  join auth.users u on lower(u.email) = i.email
  where u.id = (select auth.uid()) and u.email_confirmed_at is not null
    and i.status = 'pending' and i.expires_at > now();
$$;

-- Aceptar exige DOS cosas: el código secreto y un correo confirmado igual al
-- invitado. Así, registrar una cuenta con un correo ajeno no basta.
create or replace function public.accept_invitation(p_code text)
returns uuid language plpgsql security definer set search_path = '' as $$
declare
  v public.organization_invitations;
  v_hash text := encode(sha256(convert_to(trim(coalesce(p_code, '')), 'UTF8')), 'hex');
  v_email text;
  v_org uuid;
  v_org_status text;
  v_status text;
begin
  if coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false) then
    raise exception 'Invitación no disponible.' using errcode = '42501';
  end if;
  select lower(email) into v_email from auth.users
   where id = auth.uid() and email_confirmed_at is not null;
  -- Sin bloqueo solo se averigua qué empresa bloquear primero
  select organization_id into v_org from public.organization_invitations
   where token_hash = v_hash and email = v_email;
  if v_org is null then
    raise exception 'Invitación no disponible.' using errcode = '42501';
  end if;

  select status into v_org_status from public.organizations
   where id = v_org for no key update;
  -- Se relee: pudo revocarse, reemitirse o cambiar mientras se esperaba
  select * into v from public.organization_invitations
   where token_hash = v_hash and organization_id = v_org for update;
  if v.id is null or v.email <> v_email or v.status <> 'pending'
     or v.expires_at <= clock_timestamp()
     or v_org_status is distinct from 'active'
     or not exists (  -- quien invitó debe conservar su autoridad
       select 1 from public.organization_members m
       where m.organization_id = v_org and m.user_id = v.invited_by
         and m.status = 'active' and private.can_manage_role(m.role, v.role)) then
    raise exception 'Invitación no disponible.' using errcode = '42501';
  end if;

  select status into v_status from public.organization_members
   where organization_id = v_org and user_id = auth.uid() for update;
  if v_status is null then
    insert into public.organization_members
      (organization_id, user_id, role, status, invited_by, joined_at)
    values (v_org, auth.uid(), v.role, 'active', v.invited_by, now());
  elsif v_status = 'invited' then
    update public.organization_members
       set role = v.role, status = 'active', invited_by = v.invited_by, joined_at = now()
     where organization_id = v_org and user_id = auth.uid();
  else
    raise exception 'Ya tienes una membresía en esta empresa.' using errcode = '42501';
  end if;

  update public.organization_invitations set status = 'accepted' where id = v.id;
  return v_org;
end;
$$;

create or replace function public.set_member_role(p_org uuid, p_user uuid, p_role text)
returns void language plpgsql security definer set search_path = '' as $$
declare v_actor text; v_target text;
begin
  v_actor := private.require_manager(p_org, p_role);
  select role into v_target from public.organization_members
   where organization_id = p_org and user_id = p_user for update;
  if p_user = auth.uid() or not private.can_manage_role(v_actor, v_target) then
    raise exception 'No puedes modificar a este miembro.' using errcode = '42501';
  end if;
  update public.organization_members set role = p_role
   where organization_id = p_org and user_id = p_user;
end;
$$;

create or replace function public.set_member_status(p_org uuid, p_user uuid, p_status text)
returns void language plpgsql security definer set search_path = '' as $$
declare v_actor text; v_target public.organization_members;
begin
  if p_status is null or p_status not in ('active', 'suspended') then
    raise exception 'Estado no válido.' using errcode = '23514';
  end if;
  v_actor := private.require_manager(p_org, 'viewer');
  select * into v_target from public.organization_members
   where organization_id = p_org and user_id = p_user for update;
  if p_user = auth.uid() or v_target.status = 'invited'
     or not private.can_manage_role(v_actor, v_target.role) then
    raise exception 'No puedes modificar a este miembro.' using errcode = '42501';
  end if;
  update public.organization_members set status = p_status where id = v_target.id;
end;
$$;

-- ------------------------------------------------------------
-- 8. Perfiles: el correo lo controla Supabase Auth
-- ------------------------------------------------------------
create or replace function private.sync_profile_email()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  update public.profiles set email = new.email where id = new.id;
  return new;
end;
$$;
drop trigger if exists on_auth_user_email_changed on auth.users;
create trigger on_auth_user_email_changed after update of email on auth.users
  for each row execute procedure private.sync_profile_email();

insert into public.profiles (id, full_name, email)
select id, coalesce(raw_user_meta_data ->> 'full_name', raw_user_meta_data ->> 'name'), email
from auth.users on conflict (id) do nothing;
update public.profiles p set email = u.email
from auth.users u where u.id = p.id and p.email is distinct from u.email;

-- ------------------------------------------------------------
-- 9. Restricciones (NOT VALID: no fallan por datos antiguos)
-- ------------------------------------------------------------
do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'organizations_name_length') then
    alter table public.organizations add constraint organizations_name_length
      check (length(name) <= 120 and length(coalesce(industry, '')) <= 80) not valid;
  end if;
  if not exists (select 1 from pg_constraint where conname = 'organization_settings_size') then
    alter table public.organization_settings add constraint organization_settings_size
      check (pg_column_size(settings) <= 65536) not valid;
  end if;
  if not exists (select 1 from pg_constraint where conname = 'subscriptions_period_order') then
    alter table public.subscriptions add constraint subscriptions_period_order
      check (current_period_end >= current_period_start) not valid;
  end if;
end;
$$;

-- ------------------------------------------------------------
-- 10. Políticas RLS
-- ------------------------------------------------------------
drop policy if exists "organizations_select_members" on public.organizations;
create policy "organizations_select_members" on public.organizations
  for select to authenticated using (private.has_membership(id, null));

drop policy if exists "members_insert_admins" on public.organization_members;
drop policy if exists "members_update_admins" on public.organization_members;
drop policy if exists "members_select_same_org" on public.organization_members;
create policy "members_select_same_org" on public.organization_members
  for select to authenticated using (
    user_id = (select auth.uid())
    or public.has_org_role(organization_id, array['owner', 'admin']));

drop policy if exists "subscriptions_select_admins" on public.subscriptions;
create policy "subscriptions_select_admins" on public.subscriptions
  for select to authenticated
  using (private.has_membership(organization_id, array['owner', 'admin']));

drop policy if exists "plans_select_active" on public.plans;
create policy "plans_select_active" on public.plans
  for select to authenticated using (
    is_active or exists (
      select 1 from public.subscriptions s where s.plan_id = plans.id
        and private.has_membership(s.organization_id, array['owner', 'admin'])));

drop policy if exists "invitations_select_admins" on public.organization_invitations;
create policy "invitations_select_admins" on public.organization_invitations
  for select to authenticated
  using (public.has_org_role(organization_id, array['owner', 'admin']));

-- ------------------------------------------------------------
-- 11. Privilegios explícitos (tablas y columnas)
-- ------------------------------------------------------------
revoke all on
  public.profiles, public.organizations, public.organization_members,
  public.organization_settings, public.plans, public.subscriptions,
  public.audit_logs, public.organization_invitations
  from public, anon, authenticated, service_role;
revoke all on sequence public.audit_logs_id_seq
  from public, anon, authenticated, service_role;

grant select on
  public.profiles, public.organizations, public.organization_members,
  public.organization_settings, public.plans, public.subscriptions,
  public.audit_logs
  to authenticated;
grant select (id, organization_id, email, role, status, invited_by,
              expires_at, created_at, updated_at)
  on public.organization_invitations to authenticated;
grant update (full_name, phone, avatar_url) on public.profiles to authenticated;
grant update (name, industry, timezone) on public.organizations to authenticated;
grant update (settings) on public.organization_settings to authenticated;

grant select, insert, update, delete on
  public.profiles, public.organizations, public.organization_members,
  public.organization_settings, public.plans, public.subscriptions,
  public.organization_invitations
  to service_role;
grant select, insert on public.audit_logs to service_role;

-- ------------------------------------------------------------
-- 12. Privilegios de funciones
-- ------------------------------------------------------------
revoke all on all functions in schema private
  from public, anon, authenticated, service_role;
revoke all on function
  public.set_updated_at(), public.handle_new_user(),
  public.is_org_member(uuid), public.has_org_role(uuid, text[]),
  public.create_organization(text, text), public.invite_member(uuid, text, text),
  public.revoke_invitation(uuid), public.my_pending_invitations(),
  public.accept_invitation(text), public.set_member_role(uuid, uuid, text),
  public.set_member_status(uuid, uuid, text),
  public.set_max_organizations_per_user(integer)
  from public, anon, authenticated, service_role;
grant execute on function
  public.is_org_member(uuid), public.has_org_role(uuid, text[]),
  public.create_organization(text, text), public.invite_member(uuid, text, text),
  public.revoke_invitation(uuid), public.my_pending_invitations(),
  public.accept_invitation(text), public.set_member_role(uuid, uuid, text),
  public.set_member_status(uuid, uuid, text),
  private.has_membership(uuid, text[])
  to authenticated;

grant execute on function public.set_max_organizations_per_user(integer) to service_role;

notify pgrst, 'reload schema';
commit;
