-- ============================================================
-- ERP SaaS - Migración 0001: Fundación multiempresa
-- Plataforma: Supabase / PostgreSQL
-- Ejecutar en un proyecto Supabase NUEVO.
-- ============================================================

begin;

-- ------------------------------------------------------------
-- 1. Función común para mantener updated_at
-- ------------------------------------------------------------
create or replace function public.set_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

-- ------------------------------------------------------------
-- 2. Perfiles vinculados a Supabase Auth
-- Un perfil representa a una persona, no a una empresa.
-- ------------------------------------------------------------
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text,
  email text,
  phone text,
  avatar_url text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, full_name, email)
  values (
    new.id,
    coalesce(new.raw_user_meta_data ->> 'full_name',
             new.raw_user_meta_data ->> 'name'),
    new.email
  )
  on conflict (id) do update
    set email = excluded.email,
        updated_at = now();

  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute procedure public.handle_new_user();

-- ------------------------------------------------------------
-- 3. Organizaciones / empresas
-- ------------------------------------------------------------
create table if not exists public.organizations (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  slug text not null unique,
  industry text,
  country_code char(2) not null default 'CL',
  currency_code char(3) not null default 'CLP',
  timezone text not null default 'America/Santiago',
  status text not null default 'active'
    check (status in ('active', 'suspended', 'closed')),
  created_by uuid not null references auth.users(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint organizations_name_not_blank check (length(trim(name)) > 0),
  constraint organizations_slug_format check (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$')
);

-- ------------------------------------------------------------
-- 4. Membresías y roles por empresa
-- Un usuario puede tener una membresía distinta en cada empresa.
-- ------------------------------------------------------------
create table if not exists public.organization_members (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null
    references public.organizations(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null default 'seller'
    check (role in ('owner', 'admin', 'manager', 'seller', 'viewer')),
  status text not null default 'active'
    check (status in ('invited', 'active', 'suspended')),
  invited_by uuid references auth.users(id),
  joined_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint organization_members_unique unique (organization_id, user_id)
);

create index if not exists idx_org_members_user
  on public.organization_members(user_id);
create index if not exists idx_org_members_org
  on public.organization_members(organization_id);

-- ------------------------------------------------------------
-- 5. Funciones auxiliares para políticas RLS
-- SECURITY DEFINER evita recursión al consultar organization_members.
-- ------------------------------------------------------------
create or replace function public.is_org_member(
  p_organization_id uuid
)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.organization_members m
    where m.organization_id = p_organization_id
      and m.user_id = (select auth.uid())
      and m.status = 'active'
  );
$$;

create or replace function public.has_org_role(
  p_organization_id uuid,
  p_allowed_roles text[]
)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.organization_members m
    where m.organization_id = p_organization_id
      and m.user_id = (select auth.uid())
      and m.status = 'active'
      and m.role = any(p_allowed_roles)
  );
$$;

revoke all on function public.is_org_member(uuid) from public;
revoke all on function public.has_org_role(uuid, text[]) from public;
grant execute on function public.is_org_member(uuid) to authenticated;
grant execute on function public.has_org_role(uuid, text[]) to authenticated;

-- ------------------------------------------------------------
-- 6. Configuración general por empresa
-- JSONB permite preferencias configurables sin crear columnas
-- para cada rubro.
-- ------------------------------------------------------------
create table if not exists public.organization_settings (
  organization_id uuid primary key
    references public.organizations(id) on delete cascade,
  settings jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint organization_settings_object
    check (jsonb_typeof(settings) = 'object')
);

-- ------------------------------------------------------------
-- 7. Planes y suscripciones SaaS
-- La suscripción de la plataforma es independiente de las ventas
-- y movimientos financieros del comercio.
-- ------------------------------------------------------------
create table if not exists public.plans (
  id uuid primary key default gen_random_uuid(),
  code text not null unique,
  name text not null,
  description text,
  monthly_price_clp integer not null check (monthly_price_clp >= 0),
  is_active boolean not null default true,
  limits jsonb not null default '{}'::jsonb,
  features jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint plans_code_format check (code ~ '^[a-z0-9_-]+$'),
  constraint plans_limits_object check (jsonb_typeof(limits) = 'object'),
  constraint plans_features_object check (jsonb_typeof(features) = 'object')
);

create table if not exists public.subscriptions (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null unique
    references public.organizations(id) on delete restrict,
  plan_id uuid not null references public.plans(id),
  status text not null default 'trial'
    check (status in ('trial', 'active', 'past_due', 'suspended', 'cancelled', 'expired')),
  starts_at timestamptz not null default now(),
  current_period_start timestamptz,
  current_period_end timestamptz,
  trial_ends_at timestamptz,
  cancelled_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- ------------------------------------------------------------
-- 8. Auditoría básica de plataforma/empresa
-- No se permite que el cliente modifique registros de auditoría.
-- ------------------------------------------------------------
create table if not exists public.audit_logs (
  id bigint generated always as identity primary key,
  organization_id uuid
    references public.organizations(id) on delete set null,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null,
  entity_type text,
  entity_id text,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  constraint audit_metadata_object
    check (jsonb_typeof(metadata) = 'object')
);

create index if not exists idx_audit_org_created
  on public.audit_logs(organization_id, created_at desc);

-- ------------------------------------------------------------
-- 9. Triggers updated_at
-- ------------------------------------------------------------
do $$
declare
  t text;
begin
  foreach t in array array[
    'profiles',
    'organizations',
    'organization_members',
    'organization_settings',
    'plans',
    'subscriptions'
  ]
  loop
    execute format('drop trigger if exists set_updated_at on public.%I', t);
    execute format(
      'create trigger set_updated_at before update on public.%I
       for each row execute procedure public.set_updated_at()', t
    );
  end loop;
end;
$$;

-- ------------------------------------------------------------
-- 10. Creación segura de una empresa
-- El usuario autenticado se convierte en owner en una sola operación.
-- El slug se genera a partir del nombre y se valida como único.
-- ------------------------------------------------------------
create or replace function public.create_organization(
  p_name text,
  p_industry text default null
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user_id uuid;
  v_org_id uuid;
  v_base_slug text;
  v_slug text;
begin
  v_user_id := auth.uid();

  if v_user_id is null then
    raise exception 'Debes iniciar sesión para crear una empresa.';
  end if;

  if p_name is null or length(trim(p_name)) = 0 then
    raise exception 'El nombre de la empresa es obligatorio.';
  end if;

  v_base_slug := trim(both '-' from regexp_replace(
    lower(trim(p_name)),
    '[^a-z0-9]+',
    '-',
    'g'
  ));

  if v_base_slug = '' then
    v_base_slug := 'empresa';
  end if;

  -- Se agrega un sufijo aleatorio para evitar colisiones de slug.
  v_slug := v_base_slug || '-' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 8);

  insert into public.organizations (
    name, slug, industry, created_by
  )
  values (
    trim(p_name), v_slug, nullif(trim(coalesce(p_industry, '')), ''), v_user_id
  )
  returning id into v_org_id;

  insert into public.organization_members (
    organization_id, user_id, role, status, joined_at
  )
  values (
    v_org_id, v_user_id, 'owner', 'active', now()
  );

  insert into public.organization_settings (organization_id)
  values (v_org_id);

  insert into public.audit_logs (
    organization_id, actor_user_id, action, entity_type, entity_id
  )
  values (
    v_org_id, v_user_id, 'organization.created', 'organization', v_org_id::text
  );

  return v_org_id;
end;
$$;

revoke all on function public.create_organization(text, text) from public;
grant execute on function public.create_organization(text, text) to authenticated;

-- ------------------------------------------------------------
-- 11. Row Level Security
-- ------------------------------------------------------------
alter table public.profiles enable row level security;
alter table public.organizations enable row level security;
alter table public.organization_members enable row level security;
alter table public.organization_settings enable row level security;
alter table public.plans enable row level security;
alter table public.subscriptions enable row level security;
alter table public.audit_logs enable row level security;

-- Perfiles: cada usuario consulta y actualiza solamente su perfil.
drop policy if exists "profiles_select_own" on public.profiles;
create policy "profiles_select_own"
  on public.profiles for select to authenticated
  using (id = (select auth.uid()));

drop policy if exists "profiles_update_own" on public.profiles;
create policy "profiles_update_own"
  on public.profiles for update to authenticated
  using (id = (select auth.uid()))
  with check (id = (select auth.uid()));

-- Organizaciones: solamente miembros activos pueden consultar.
drop policy if exists "organizations_select_members" on public.organizations;
create policy "organizations_select_members"
  on public.organizations for select to authenticated
  using (public.is_org_member(id));

drop policy if exists "organizations_update_admins" on public.organizations;
create policy "organizations_update_admins"
  on public.organizations for update to authenticated
  using (public.has_org_role(id, array['owner', 'admin']))
  with check (public.has_org_role(id, array['owner', 'admin']));

-- No hay INSERT/DELETE directo de organizaciones desde el cliente.
-- La creación se realiza mediante create_organization().

-- Membresías: cada miembro activo puede ver miembros de su empresa.
drop policy if exists "members_select_same_org" on public.organization_members;
create policy "members_select_same_org"
  on public.organization_members for select to authenticated
  using (
    user_id = (select auth.uid())
    or public.is_org_member(organization_id)
  );

drop policy if exists "members_insert_admins" on public.organization_members;
create policy "members_insert_admins"
  on public.organization_members for insert to authenticated
  with check (
    public.has_org_role(organization_id, array['owner', 'admin'])
    and role <> 'owner'
  );

drop policy if exists "members_update_admins" on public.organization_members;
create policy "members_update_admins"
  on public.organization_members for update to authenticated
  using (
    public.has_org_role(organization_id, array['owner', 'admin'])
    and role <> 'owner'
  )
  with check (
    public.has_org_role(organization_id, array['owner', 'admin'])
    and role <> 'owner'
  );

-- La eliminación de membresías queda reservada a funciones administrativas
-- que implementaremos en una migración posterior.

-- Configuración: lectura para miembros; edición para owner/admin.
drop policy if exists "settings_select_members" on public.organization_settings;
create policy "settings_select_members"
  on public.organization_settings for select to authenticated
  using (public.is_org_member(organization_id));

drop policy if exists "settings_update_admins" on public.organization_settings;
create policy "settings_update_admins"
  on public.organization_settings for update to authenticated
  using (public.has_org_role(organization_id, array['owner', 'admin']))
  with check (public.has_org_role(organization_id, array['owner', 'admin']));

-- Planes: lectura para usuarios autenticados; cambios solo desde backend.
drop policy if exists "plans_select_active" on public.plans;
create policy "plans_select_active"
  on public.plans for select to authenticated
  using (is_active = true);

-- Suscripciones: solo owner/admin de la empresa puede consultarlas.
drop policy if exists "subscriptions_select_admins" on public.subscriptions;
create policy "subscriptions_select_admins"
  on public.subscriptions for select to authenticated
  using (
    public.has_org_role(organization_id, array['owner', 'admin'])
  );

-- Auditoría: owner/admin puede consultar registros de su empresa.
-- No se habilita escritura directa desde el cliente.
drop policy if exists "audit_select_admins" on public.audit_logs;
create policy "audit_select_admins"
  on public.audit_logs for select to authenticated
  using (
    organization_id is not null
    and public.has_org_role(organization_id, array['owner', 'admin'])
  );

-- ------------------------------------------------------------
-- 12. Privilegios mínimos para el cliente autenticado
-- RLS sigue siendo la barrera efectiva de acceso por fila.
-- ------------------------------------------------------------
grant select, update on public.profiles to authenticated;
grant select, update on public.organizations to authenticated;
grant select, insert, update on public.organization_members to authenticated;
grant select, update on public.organization_settings to authenticated;
grant select on public.plans to authenticated;
grant select on public.subscriptions to authenticated;
grant select on public.audit_logs to authenticated;

commit;

-- ============================================================
-- FIN MIGRACIÓN 0001
-- ============================================================
