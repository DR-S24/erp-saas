-- ============================================================
-- Pruebas de seguridad 0002 (ejecutar completo en SQL Editor)
-- Todo dato de prueba se revierte solo. Resultado: una tabla.
-- Las pruebas "como usuario" usan el rol authenticated/anon + JWT.
-- Las marcadas [admin SQL] usan tu rol postgres a propósito.
-- ============================================================

-- El cambio de rol ocurre FUERA del bloque que captura errores: si falla,
-- la prueba se detiene en vez de contarse como "acceso denegado".
create or replace function pg_temp.login(p_uid uuid, p_role text, p_extra jsonb)
returns void language plpgsql as $f$
begin
  perform set_config('request.jwt.claim.sub', coalesce(p_uid::text, ''), true);
  perform set_config('request.jwt.claims',
    (jsonb_build_object('sub', p_uid, 'role', p_role) || p_extra)::text, true);
  execute format('set local role %I', p_role);
  if current_user <> p_role then
    raise exception 'El arnés no pudo asumir el rol %', p_role;
  end if;
end $f$;

create or replace function pg_temp.probe(p_uid uuid, p_sql text,
  p_role text default 'authenticated', p_extra jsonb default '{}')
returns text language plpgsql as $f$
declare n bigint; res text;
begin
  perform pg_temp.login(p_uid, p_role, p_extra);
  begin
    execute p_sql;
    get diagnostics n = row_count;
    res := 'OK:' || n;
  exception when others then
    res := 'ERR:' || sqlstate || ':' || sqlerrm;
  end;
  reset role;
  return res;
end $f$;

-- Ejecuta como un usuario y devuelve el valor (falla ruidosamente)
create or replace function pg_temp.val(p_uid uuid, p_sql text)
returns text language plpgsql as $f$
declare v text;
begin
  perform pg_temp.login(p_uid, 'authenticated', '{}');
  execute p_sql into v;
  reset role;
  return v;
end $f$;

-- Los errores esperados comparan código Y mensaje (patrón LIKE)
create or replace function pg_temp.t(p_name text, p_got text, p_expected text)
returns jsonb language sql as $f$
  select jsonb_build_array(jsonb_build_object(
    'n', p_name, 'got', p_got, 'exp', p_expected,
    'ok', coalesce(p_got like p_expected, false)));
$f$;

-- Privilegios EFECTIVOS (incluyen PUBLIC y roles heredados)
create or replace function pg_temp.tablas() returns text[] language sql as $f$
  select array['audit_logs', 'organization_invitations', 'organization_members',
    'organization_settings', 'organizations', 'plans', 'profiles',
    'subscriptions', 'platform_limits'];
$f$;

create or replace function pg_temp.priv_tabla(p_role text) returns text language sql as $f$
  select coalesce(string_agg(c.relname || '=' || x.privs, ',' order by c.relname), '')
  from pg_class c
  join pg_namespace ns on ns.oid = c.relnamespace and ns.nspname in ('public', 'private')
  cross join lateral (
    select string_agg(k.priv, '+' order by k.ord) as privs
    from unnest(array['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'])
         with ordinality as k(priv, ord)
    where has_table_privilege(p_role, c.oid, k.priv)) x
  where c.relkind = 'r' and c.relname = any(pg_temp.tablas()) and x.privs is not null;
$f$;

create or replace function pg_temp.priv_col(p_role text, p_priv text, p_table text default null)
returns text language sql as $f$
  select coalesce(string_agg(
    case when p_table is null then c.relname || '.' else '' end || att.attname,
    ',' order by c.relname, att.attname), '')
  from pg_class c
  join pg_namespace ns on ns.oid = c.relnamespace and ns.nspname in ('public', 'private')
  join pg_attribute att on att.attrelid = c.oid and att.attnum > 0 and not att.attisdropped
  where c.relkind = 'r' and c.relname = any(pg_temp.tablas())
    and (p_table is null or c.relname = p_table)
    and has_column_privilege(p_role, c.oid, att.attnum, p_priv);
$f$;

create or replace function pg_temp.priv_fn(p_role text) returns text language sql as $f$
  select coalesce(string_agg(ns.nspname || '.' || pr.proname, ','
                             order by ns.nspname, pr.proname), '')
  from pg_proc pr
  join pg_namespace ns on ns.oid = pr.pronamespace
  where (ns.nspname = 'private' or (ns.nspname = 'public' and pr.proname = any(array[
      'set_updated_at', 'handle_new_user', 'is_org_member', 'has_org_role',
      'create_organization', 'invite_member', 'revoke_invitation',
      'my_pending_invitations', 'accept_invitation', 'set_member_role',
      'set_member_status', 'set_max_organizations_per_user'])))
    and has_function_privilege(p_role, pr.oid, 'EXECUTE');
$f$;

do $test$
declare
  r jsonb := '[]';
  adm text := current_user;
  ao uuid := gen_random_uuid();  -- owner A
  aa uuid := gen_random_uuid();  -- admin A
  a2 uuid := gen_random_uuid();  -- admin A (2)
  se uuid := gen_random_uuid();  -- seller A
  bo uuid := gen_random_uuid();  -- owner B
  inv uuid := gen_random_uuid(); -- invitado
  inv2 uuid := gen_random_uuid();
  out_ uuid := gen_random_uuid(); -- sin empresa
  a uuid; b uuid; pl uuid; u uuid; t text; q text; code text; code2 text; iv uuid;
begin
  begin
    foreach u in array array[ao, aa, a2, se, bo, inv, inv2, out_] loop
      insert into auth.users (id, email, email_confirmed_at)
      values (u, u::text || '@test.invalid', now());
    end loop;

    -- ---------- Controles del propio arnés ----------
    r := r || pg_temp.t('arnés: usa rol authenticated y el JWT indicado',
      pg_temp.probe(ao, format($$select 1 where current_user = 'authenticated' and auth.uid() = %L$$, ao)), 'OK:1');
    r := r || pg_temp.t('arnés: un error ajeno no cuenta como denegación',
      pg_temp.probe(ao, 'select 1/0'), 'ERR:22012:%');

    -- ---------- Creación de empresa ----------
    r := r || pg_temp.t('anon no puede crear empresa',
      pg_temp.probe(null, $$select public.create_organization('X')$$, 'anon'),
      'ERR:42501:permission denied for function%');
    r := r || pg_temp.t('sesión anónima no crea empresa',
      pg_temp.probe(out_, $$select public.create_organization('X')$$, 'authenticated', '{"is_anonymous":true}'),
      'ERR:42501:Debes iniciar%');
    r := r || pg_temp.t('owner A crea empresa',
      pg_temp.probe(ao, $$select public.create_organization('Ferretería Ñuñoa A')$$), 'OK:1');
    r := r || pg_temp.t('owner B crea empresa',
      pg_temp.probe(bo, $$select public.create_organization('Empresa B')$$), 'OK:1');
    select id into a from public.organizations where created_by = ao;
    select id into b from public.organizations where created_by = bo;

    r := r || pg_temp.t('slug sin perder tildes ni ñ',
      (select (slug like 'ferreteria-nunoa-a-%')::text from public.organizations where id = a), 'true');
    r := r || pg_temp.t('membresía owner creada',
      (select count(*)::text from public.organization_members
        where organization_id = a and user_id = ao and role = 'owner' and status = 'active'), '1');
    r := r || pg_temp.t('configuración inicial creada',
      (select count(*)::text from public.organization_settings where organization_id = a), '1');
    r := r || pg_temp.t('auditoría de creación',
      (select count(*)::text from public.audit_logs
        where organization_id = a and action = 'organization.created'), '1');

    insert into public.organization_members (organization_id, user_id, role, status)
    values (a, aa, 'admin', 'active'), (a, a2, 'admin', 'active'), (a, se, 'seller', 'active');
    insert into public.plans (code, name, monthly_price_clp)
    values ('test-' || substr(ao::text, 1, 8), 'Plan prueba', 1) returning id into pl;
    insert into public.subscriptions (organization_id, plan_id) values (a, pl), (b, pl);

    -- ---------- Aislamiento entre empresas ----------
    -- B debe tener datos en cada tabla: leer 0 filas de una tabla vacía no prueba nada
    perform pg_temp.val(bo, format($$select public.invite_member(%L, 'b@test.invalid', 'seller')$$, b));
    r := r || pg_temp.t('A lee su empresa',
      pg_temp.probe(ao, format('select 1 from public.organizations where id = %L', a)), 'OK:1');
    foreach t in array array['organization_members', 'organization_settings',
                             'subscriptions', 'audit_logs', 'organization_invitations'] loop
      q := format('select 1 from public.%I where organization_id = %L limit 1', t, b);
      r := r || pg_temp.t('control: B sí lee su ' || t, pg_temp.probe(bo, q), 'OK:1');
      r := r || pg_temp.t('A no lee ' || t || ' de B', pg_temp.probe(ao, q), 'OK:0');
    end loop;
    r := r || pg_temp.t('A no lee empresa B',
      pg_temp.probe(ao, format('select 1 from public.organizations where id = %L', b)), 'OK:0');
    r := r || pg_temp.t('B no lee empresa A',
      pg_temp.probe(bo, format('select 1 from public.organizations where id = %L', a)), 'OK:0');

    alter table public.organizations disable row level security;
    r := r || pg_temp.t('control: sin RLS la prueba SÍ detecta la fuga',
      pg_temp.probe(ao, format('select 1 from public.organizations where id = %L', b)), 'OK:1');
    alter table public.organizations enable row level security;

    r := r || pg_temp.t('A no modifica empresa B',
      pg_temp.probe(ao, format('update public.organizations set name = %L where id = %L', 'hack', b)), 'OK:0');
    r := r || pg_temp.t('A no modifica configuración B',
      pg_temp.probe(ao, format($$update public.organization_settings set settings = '{"x":1}' where organization_id = %L$$, b)), 'OK:0');
    r := r || pg_temp.t('datos de B intactos',
      (select (o.name = 'Empresa B' and s.settings = '{}')::text from public.organizations o
         join public.organization_settings s on s.organization_id = o.id where o.id = b), 'true');
    r := r || pg_temp.t('A no invita en B',
      pg_temp.probe(ao, format($$select public.invite_member(%L, 'x@test.invalid', 'seller')$$, b)), 'ERR:42501:No autorizado%');
    r := r || pg_temp.t('A no cambia roles en B',
      pg_temp.probe(ao, format($$select public.set_member_role(%L, %L, 'viewer')$$, b, bo)), 'ERR:42501:No autorizado%');
    r := r || pg_temp.t('usuario sin empresa no ve ninguna',
      pg_temp.probe(out_, 'select 1 from public.organizations'), 'OK:0');
    foreach t in array array['profiles', 'organizations', 'organization_members',
        'organization_settings', 'plans', 'subscriptions', 'audit_logs', 'organization_invitations'] loop
      r := r || pg_temp.t('anon sin acceso a ' || t,
        pg_temp.probe(null, format('select 1 from public.%I', t), 'anon'),
        'ERR:42501:permission denied for table ' || t);
    end loop;

    -- ---------- Escalamiento de privilegios ----------
    r := r || pg_temp.t('admin no inserta membresías directo',
      pg_temp.probe(aa, format($$insert into public.organization_members (organization_id, user_id, role) values (%L, %L, 'admin')$$, a, out_)), 'ERR:42501:permission denied for table %');
    r := r || pg_temp.t('seller no se cambia el rol directo',
      pg_temp.probe(se, format($$update public.organization_members set role = 'owner' where user_id = %L$$, se)), 'ERR:42501:permission denied for table %');
    r := r || pg_temp.t('admin no borra miembros',
      pg_temp.probe(aa, format('delete from public.organization_members where user_id = %L', se)), 'ERR:42501:permission denied for table %');
    r := r || pg_temp.t('admin no invita admins',
      pg_temp.probe(aa, format($$select public.invite_member(%L, 'x@test.invalid', 'admin')$$, a)), 'ERR:42501:Tu rol no permite%');
    r := r || pg_temp.t('admin no invita owners',
      pg_temp.probe(aa, format($$select public.invite_member(%L, 'x@test.invalid', 'owner')$$, a)), 'ERR:42501:Tu rol no permite%');
    r := r || pg_temp.t('admin no se hace owner',
      pg_temp.probe(aa, format($$select public.set_member_role(%L, %L, 'owner')$$, a, aa)), 'ERR:42501:Tu rol no permite%');
    r := r || pg_temp.t('admin no degrada a otro admin',
      pg_temp.probe(aa, format($$select public.set_member_role(%L, %L, 'viewer')$$, a, a2)), 'ERR:42501:No puedes modificar%');
    r := r || pg_temp.t('admin no suspende al owner',
      pg_temp.probe(aa, format($$select public.set_member_status(%L, %L, 'suspended')$$, a, ao)), 'ERR:42501:No puedes modificar%');
    r := r || pg_temp.t('admin sí cambia a un seller',
      pg_temp.probe(aa, format($$select public.set_member_role(%L, %L, 'manager')$$, a, se)), 'OK:1');
    r := r || pg_temp.t('manager no invita',
      pg_temp.probe(se, format($$select public.invite_member(%L, 'x@test.invalid', 'viewer')$$, a)), 'ERR:42501:No autorizado%');
    r := r || pg_temp.t('control: owner ve la lista completa',
      pg_temp.probe(ao, 'select 1 from public.organization_members'), 'OK:4');
    r := r || pg_temp.t('control: admin ve la lista completa',
      pg_temp.probe(aa, 'select 1 from public.organization_members'), 'OK:4');
    r := r || pg_temp.t('control: owner ve auditoría',
      pg_temp.probe(ao, 'select 1 from public.audit_logs limit 1'), 'OK:1');
    r := r || pg_temp.t('no-admin solo ve su membresía',
      pg_temp.probe(se, 'select 1 from public.organization_members'), 'OK:1');
    r := r || pg_temp.t('no-admin no ve auditoría',
      pg_temp.probe(se, 'select 1 from public.audit_logs'), 'OK:0');
    r := r || pg_temp.t('no-admin no edita la empresa',
      pg_temp.probe(se, format($$update public.organizations set name = 'x' where id = %L$$, a)), 'OK:0');

    -- ---------- Columnas críticas ----------
    foreach q in array array['status = ''active''', 'created_by = gen_random_uuid()',
        'slug = ''otro''', 'id = gen_random_uuid()', 'currency_code = ''USD'''] loop
      r := r || pg_temp.t('owner no modifica ' || split_part(q, ' ', 1),
        pg_temp.probe(ao, format('update public.organizations set %s where id = %L', q, a)), 'ERR:42501:permission denied for table %');
    end loop;
    r := r || pg_temp.t('owner sí cambia el nombre',
      pg_temp.probe(ao, format($$update public.organizations set name = 'Nuevo' where id = %L$$, a)), 'OK:1');
    r := r || pg_temp.t('zona horaria inválida rechazada',
      pg_temp.probe(ao, format($$update public.organizations set timezone = 'Luna/Base' where id = %L$$, a)), 'ERR:23514:Zona horaria%');
    r := r || pg_temp.t('owner sí edita configuración',
      pg_temp.probe(ao, format($$update public.organization_settings set settings = '{"x":1}' where organization_id = %L$$, a)), 'OK:1');
    r := r || pg_temp.t('no se cambia organization_id de configuración',
      pg_temp.probe(ao, format('update public.organization_settings set organization_id = %L where organization_id = %L', b, a)), 'ERR:42501:permission denied for table %');
    r := r || pg_temp.t('usuario no falsifica su correo',
      pg_temp.probe(se, $$update public.profiles set email = 'jefe@test.invalid'$$), 'ERR:42501:permission denied for table %');
    r := r || pg_temp.t('usuario edita solo su perfil',
      pg_temp.probe(se, $$update public.profiles set full_name = 'Yo'$$), 'OK:1');

    -- ---------- Suscripciones y auditoría ----------
    r := r || pg_temp.t('owner lee su suscripción',
      pg_temp.probe(ao, 'select 1 from public.subscriptions'), 'OK:1');
    r := r || pg_temp.t('owner no modifica suscripción',
      pg_temp.probe(ao, $$update public.subscriptions set status = 'active'$$), 'ERR:42501:permission denied for table %');
    r := r || pg_temp.t('owner no modifica planes',
      pg_temp.probe(ao, 'update public.plans set monthly_price_clp = 0'), 'ERR:42501:permission denied for table %');
    r := r || pg_temp.t('owner no inserta auditoría',
      pg_temp.probe(ao, format($$insert into public.audit_logs (organization_id, action) values (%L, 'falso')$$, a)), 'ERR:42501:permission denied for table %');
    r := r || pg_temp.t('owner no borra auditoría',
      pg_temp.probe(ao, 'delete from public.audit_logs'), 'ERR:42501:permission denied for table %');
    r := r || pg_temp.t('[admin SQL] auditoría no se edita',
      pg_temp.probe(null, format($$update public.audit_logs set action = 'x' where organization_id = %L$$, a), adm), 'ERR:42501:Los registros de auditoría%');
    r := r || pg_temp.t('[admin SQL] auditoría no se borra',
      pg_temp.probe(null, format('delete from public.audit_logs where organization_id = %L', a), adm), 'ERR:42501:Los registros de auditoría%');
    r := r || pg_temp.t('cambio de rol quedó auditado',
      (select (count(*) > 0)::text from public.audit_logs where organization_id = a
        and action = 'organization_members.update' and actor_user_id = aa), 'true');

    -- ---------- Propietario ----------
    r := r || pg_temp.t('[admin SQL] último owner no se degrada',
      pg_temp.probe(null, format($$update public.organization_members set role = 'admin' where user_id = %L$$, ao), adm), 'ERR:23514:La empresa debe conservar%');
    r := r || pg_temp.t('[admin SQL] último owner no se borra',
      pg_temp.probe(null, format('delete from public.organization_members where user_id = %L', ao), adm), 'ERR:23514:La empresa debe conservar%');
    r := r || pg_temp.t('[admin SQL] membresía no cambia de empresa',
      pg_temp.probe(null, format('update public.organization_members set organization_id = %L where user_id = %L', b, se), adm), 'ERR:23514:No se puede reasignar%');

    r := r || pg_temp.t('[admin SQL] miembro no owner sí se elimina',
      pg_temp.probe(null, format('delete from public.organization_members where organization_id = %L and user_id = %L', a, se), adm), 'OK:1');

    -- ---------- Invitaciones ----------
    -- inv = invitado legítimo; inv2 = segundo invitado
    t := inv::text || '@test.invalid';
    code := pg_temp.val(aa, format('select public.invite_member(%L, %L, %L)', a, t, 'seller'));
    r := r || pg_temp.t('vigencia de 7 días',
      (select (expires_at - created_at = interval '7 days')::text
         from public.organization_invitations where email = t), 'true');
    r := r || pg_temp.t('el código no se guarda en claro',
      (select (token_hash <> code)::text from public.organization_invitations where email = t), 'true');
    r := r || pg_temp.t('admin no lee el hash del código',
      pg_temp.probe(aa, 'select token_hash from public.organization_invitations'), 'ERR:42501:permission denied%');
    q := format('select public.accept_invitation(%L)', code);
    r := r || pg_temp.t('código correcto + otro correo: rechazado',
      pg_temp.probe(out_, q), 'ERR:42501:Invitación no disponible%');
    r := r || pg_temp.t('correo correcto + código falso: rechazado',
      pg_temp.probe(inv, $$select public.accept_invitation('codigo-falso')$$), 'ERR:42501:Invitación no disponible%');
    update auth.users set email_confirmed_at = null where id = inv;
    r := r || pg_temp.t('correo sin confirmar: rechazado',
      pg_temp.probe(inv, q), 'ERR:42501:Invitación no disponible%');
    r := r || pg_temp.t('correo sin confirmar: no ve invitaciones',
      pg_temp.probe(inv, 'select * from public.my_pending_invitations()'), 'OK:0');
    update auth.users set email_confirmed_at = now() where id = inv;
    r := r || pg_temp.t('sesión anónima: rechazada',
      pg_temp.probe(inv, q, 'authenticated', '{"is_anonymous":true}'), 'ERR:42501:Invitación no disponible%');
    update public.organization_invitations set expires_at = now() - interval '1 second' where email = t;
    r := r || pg_temp.t('invitación vencida: rechazada',
      pg_temp.probe(inv, q), 'ERR:42501:Invitación no disponible%');
    code2 := pg_temp.val(aa, format('select public.invite_member(%L, %L, %L)', a, t, 'seller'));
    r := r || pg_temp.t('reinvitar anula el código anterior',
      pg_temp.probe(inv, q), 'ERR:42501:Invitación no disponible%');
    r := r || pg_temp.t('invitado ve su invitación',
      pg_temp.probe(inv, 'select * from public.my_pending_invitations()'), 'OK:1');
    q := format('select public.accept_invitation(%L)', code2);
    r := r || pg_temp.t('invitado acepta', pg_temp.probe(inv, q), 'OK:1');
    r := r || pg_temp.t('queda como seller activo',
      (select role || ':' || status from public.organization_members
        where organization_id = a and user_id = inv), 'seller:active');
    r := r || pg_temp.t('no se acepta dos veces', pg_temp.probe(inv, q), 'ERR:42501:Invitación no disponible%');

    code := pg_temp.val(aa, format('select public.invite_member(%L, %L, %L)', a, inv2::text || '@test.invalid', 'seller'));

    -- ---------- Usuario suspendido ----------
    r := r || pg_temp.t('control: antes de suspender ve configuración',
      pg_temp.probe(aa, 'select 1 from public.organization_settings'), 'OK:1');
    r := r || pg_temp.t('owner suspende al admin',
      pg_temp.probe(ao, format($$select public.set_member_status(%L, %L, 'suspended')$$, a, aa)), 'OK:1');
    r := r || pg_temp.t('invitación de admin suspendido queda nula',
      pg_temp.probe(inv2, format('select public.accept_invitation(%L)', code)), 'ERR:42501:Invitación no disponible%');
    r := r || pg_temp.t('suspendido no ve la empresa',
      pg_temp.probe(aa, 'select 1 from public.organizations'), 'OK:0');
    r := r || pg_temp.t('suspendido no ve configuración',
      pg_temp.probe(aa, 'select 1 from public.organization_settings'), 'OK:0');
    r := r || pg_temp.t('suspendido no invita',
      pg_temp.probe(aa, format($$select public.invite_member(%L, 'x@test.invalid', 'viewer')$$, a)), 'ERR:42501:No autorizado%');

    -- ---------- Regresión: revocación con datos actuales ----------
    t := 'rev@test.invalid';
    perform pg_temp.val(a2, format('select public.invite_member(%L, %L, %L)', a, t, 'seller'));
    select id into iv from public.organization_invitations where email = t;
    q := format('select public.revoke_invitation(%L)', iv);
    r := r || pg_temp.t('otra empresa no revoca',
      pg_temp.probe(bo, q), 'ERR:42501:Invitación no disponible%');
    perform pg_temp.val(ao, format('select public.invite_member(%L, %L, %L)', a, t, 'admin'));
    r := r || pg_temp.t('admin no revoca una invitación elevada a admin',
      pg_temp.probe(a2, q), 'ERR:42501:Tu rol no permite%');
    r := r || pg_temp.t('la invitación sigue pendiente',
      (select status || ':' || role from public.organization_invitations where id = iv), 'pending:admin');
    r := r || pg_temp.t('owner revoca', pg_temp.probe(ao, q), 'OK:1');
    r := r || pg_temp.t('no se revoca dos veces',
      pg_temp.probe(ao, q), 'ERR:42501:Invitación no disponible%');
    select id into iv from public.organization_invitations
     where email = inv::text || '@test.invalid' and status = 'accepted';
    r := r || pg_temp.t('no se revoca una invitación aceptada',
      pg_temp.probe(ao, format('select public.revoke_invitation(%L)', iv)), 'ERR:42501:Invitación no disponible%');

    t := out_::text || '@test.invalid';
    code := pg_temp.val(ao, format('select public.invite_member(%L, %L, %L)', a, t, 'seller'));
    select id into iv from public.organization_invitations where email = t and status = 'pending';
    r := r || pg_temp.t('owner revoca antes de la aceptación',
      pg_temp.probe(ao, format('select public.revoke_invitation(%L)', iv)), 'OK:1');
    r := r || pg_temp.t('código revocado no se acepta',
      pg_temp.probe(out_, format('select public.accept_invitation(%L)', code)), 'ERR:42501:Invitación no disponible%');
    -- Queda pendiente para probar la empresa suspendida
    code2 := pg_temp.val(ao, format('select public.invite_member(%L, %L, %L)', a, t, 'seller'));
    select id into iv from public.organization_invitations where email = t and status = 'pending';

    -- ---------- Empresa suspendida ----------
    update public.organizations set status = 'suspended' where id = a;
    r := r || pg_temp.t('empresa suspendida: owner ve su estado',
      pg_temp.probe(ao, 'select 1 from public.organizations'), 'OK:1');
    r := r || pg_temp.t('empresa suspendida: owner ve suscripción',
      pg_temp.probe(ao, 'select 1 from public.subscriptions'), 'OK:1');
    r := r || pg_temp.t('empresa suspendida: sin configuración',
      pg_temp.probe(ao, 'select 1 from public.organization_settings'), 'OK:0');
    r := r || pg_temp.t('empresa suspendida: no edita',
      pg_temp.probe(ao, $$update public.organizations set name = 'x'$$), 'OK:0');
    r := r || pg_temp.t('empresa suspendida: no invita',
      pg_temp.probe(ao, format($$select public.invite_member(%L, 'x@test.invalid', 'viewer')$$, a)), 'ERR:42501:No autorizado%');
    r := r || pg_temp.t('empresa suspendida: no revoca',
      pg_temp.probe(ao, format('select public.revoke_invitation(%L)', iv)), 'ERR:42501:Invitación no disponible%');
    r := r || pg_temp.t('empresa suspendida: no se acepta invitación',
      pg_temp.probe(out_, format('select public.accept_invitation(%L)', code2)), 'ERR:42501:Invitación no disponible%');
    r := r || pg_temp.t('empresa B no se ve afectada',
      pg_temp.probe(bo, 'select 1 from public.organization_settings'), 'OK:1');

    -- ---------- Límite técnico configurable ----------
    q := 'select public.set_max_organizations_per_user(2)';
    r := r || pg_temp.t('usuario no cambia el límite',
      pg_temp.probe(ao, q), 'ERR:42501:permission denied for function%');
    r := r || pg_temp.t('usuario no lee la tabla de límites',
      pg_temp.probe(ao, 'select 1 from private.platform_limits'), 'ERR:42501:permission denied%');
    r := r || pg_temp.t('backend sí cambia el límite',
      pg_temp.probe(null, q, 'service_role'), 'OK:1');
    r := r || pg_temp.t('límite 0 rechazado',
      pg_temp.probe(null, 'select public.set_max_organizations_per_user(0)', 'service_role'), 'ERR:23514:El límite%');
    q := $$select public.create_organization('Tope')$$;
    r := r || pg_temp.t('primera empresa permitida', pg_temp.probe(out_, q), 'OK:1');
    r := r || pg_temp.t('segunda empresa permitida', pg_temp.probe(out_, q), 'OK:1');
    r := r || pg_temp.t('tercera rechazada con límite 2',
      pg_temp.probe(out_, q), 'ERR:23514:Alcanzaste el máximo%');
    perform pg_temp.probe(null, 'select public.set_max_organizations_per_user(3)', 'service_role');
    r := r || pg_temp.t('al subir el límite se permite', pg_temp.probe(out_, q), 'OK:1');
    r := r || pg_temp.t('cambio de límite auditado',
      (select (count(*) >= 2)::text from public.audit_logs where action = 'platform.limit_changed'), 'true');

    -- ---------- Configuración global ----------
    r := r || pg_temp.t('todas las tablas public tienen RLS',
      (select count(*)::text from pg_class where relnamespace = 'public'::regnamespace
        and relkind in ('r', 'p') and not relrowsecurity), '0');
    r := r || pg_temp.t('authenticated sin TRUNCATE en auditoría',
      has_table_privilege('authenticated', 'public.audit_logs', 'TRUNCATE')::text, 'false');

    -- ---------- Privilegios efectivos ----------
    r := r || pg_temp.t('tablas: anon sin privilegios', pg_temp.priv_tabla('anon'), '');
    r := r || pg_temp.t('tablas: authenticated solo lectura', pg_temp.priv_tabla('authenticated'),
      'audit_logs=SELECT,organization_members=SELECT,organization_settings=SELECT,organizations=SELECT,plans=SELECT,profiles=SELECT,subscriptions=SELECT');
    r := r || pg_temp.t('tablas: service_role exacto', pg_temp.priv_tabla('service_role'),
      'audit_logs=SELECT+INSERT,' || (select string_agg(x || '=SELECT+INSERT+UPDATE+DELETE', ',' order by ord)
        from unnest(array['organization_invitations','organization_members','organization_settings',
          'organizations','plans','profiles','subscriptions']) with ordinality as k(x, ord)));
    foreach t in array array['SELECT', 'INSERT', 'UPDATE', 'REFERENCES'] loop
      r := r || pg_temp.t('columnas: anon sin ' || t, pg_temp.priv_col('anon', t), '');
    end loop;
    r := r || pg_temp.t('columnas: authenticated UPDATE exacto', pg_temp.priv_col('authenticated', 'UPDATE'),
      'organization_settings.settings,organizations.industry,organizations.name,organizations.timezone,profiles.avatar_url,profiles.full_name,profiles.phone');
    r := r || pg_temp.t('columnas: authenticated sin INSERT', pg_temp.priv_col('authenticated', 'INSERT'), '');
    r := r || pg_temp.t('columnas: authenticated sin REFERENCES', pg_temp.priv_col('authenticated', 'REFERENCES'), '');
    r := r || pg_temp.t('columnas: invitaciones visibles sin token_hash',
      pg_temp.priv_col('authenticated', 'SELECT', 'organization_invitations'),
      'created_at,email,expires_at,id,invited_by,organization_id,role,status,updated_at');
    r := r || pg_temp.t('funciones: anon ninguna', pg_temp.priv_fn('anon'), '');
    r := r || pg_temp.t('funciones: authenticated exactas', pg_temp.priv_fn('authenticated'),
      'private.has_membership,public.accept_invitation,public.create_organization,public.has_org_role,public.invite_member,public.is_org_member,public.my_pending_invitations,public.revoke_invitation,public.set_member_role,public.set_member_status');
    r := r || pg_temp.t('funciones: service_role solo el límite', pg_temp.priv_fn('service_role'),
      'public.set_max_organizations_per_user');
    foreach t in array array['anon', 'authenticated', 'service_role'] loop
      r := r || pg_temp.t('secuencia de auditoría sin acceso: ' || t,
        has_sequence_privilege(t, 'public.audit_logs_id_seq', 'USAGE,SELECT,UPDATE')::text, 'false');
    end loop;
    r := r || pg_temp.t('esquemas: uso y creación',
      concat_ws(',', has_schema_privilege('anon', 'private', 'USAGE')::text,
        has_schema_privilege('authenticated', 'private', 'USAGE')::text,
        has_schema_privilege('authenticated', 'private', 'CREATE')::text,
        has_schema_privilege('anon', 'public', 'CREATE')::text,
        has_schema_privilege('authenticated', 'public', 'CREATE')::text),
      'false,true,false,false,false');
    r := r || pg_temp.t('roles API sin superuser ni bypassrls',
      (select count(*)::text from pg_roles
        where rolname in ('anon', 'authenticated') and (rolsuper or rolbypassrls)), '0');
    execute 'create table public.zz_prueba_priv (x int)';
    execute 'create function public.zz_prueba_fn() returns int language sql as ''select 1''';
    foreach t in array array['anon', 'authenticated'] loop
      r := r || pg_temp.t('objeto nuevo sin permisos implícitos: ' || t,
        (has_table_privilege(t, 'public.zz_prueba_priv', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
         or has_function_privilege(t, 'public.zz_prueba_fn()', 'EXECUTE'))::text, 'false');
    end loop;

    raise exception using errcode = 'P0T01';  -- revierte todo
  exception when sqlstate 'P0T01' then
    null;
  end;
  perform set_config('erp_test.results', r::text, false);
end $test$;

with res as (
  select x ->> 'n' as prueba, (x ->> 'ok')::boolean as ok,
         x ->> 'exp' as esperado, x ->> 'got' as obtenido, ord
  from jsonb_array_elements(current_setting('erp_test.results')::jsonb)
       with ordinality as j(x, ord)
)
select resultado, prueba, esperado, obtenido from (
  select 0 as grupo, 0::bigint as ord, 'RESUMEN' as resultado,
         count(*) filter (where ok) || ' correctas de ' || count(*) || ' (deben ser 145)' as prueba,
         null as esperado, null as obtenido from res
  union all
  select case when ok then 2 else 1 end, ord,
         case when ok then 'OK' else 'FALLA' end, prueba, esperado, obtenido from res
) z order by grupo, ord;
