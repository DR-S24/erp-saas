# Pruebas

## Antes de ejecutar (proyecto de desarrollo del SaaS)
`select to_regclass('public.organizations') as saas, to_regclass('public.products') as erp_anterior;`
Esperado: `saas` = organizations, `erp_anterior` = NULL.

## Orden
1. `supabase/migrations/0002_security_hardening.sql` (SQL Editor, archivo completo). Esperado: Success.
2. `supabase/tests/0002_security_tests.sql` (archivo completo). Esperado: `145 correctas de 145 (deben ser 145)`. Repetir solo en desarrollo.

Los datos de prueba se revierten. Las pruebas marcadas [admin SQL] usan el rol administrador; las demás simulan authenticated/anon con JWT. No prueban la API HTTP ni la concurrencia.

## Resultados
Ejecutadas en Supabase por el responsable (reportado el 26/12/2026): 145 correctas de 145, 0 fallidas.

## Auditoría de dependencias (26/12/2026, reportada)
Antes de la corrección: `npm audit` 3 (1 moderada, 2 críticas); `npm audit --omit=dev` 0. Después: ambas 0.

## Pendiente
- Concurrencia (casos A, B y C): NO ejecutada.
- API HTTP: NO probada. La pantalla de conexión cubre solo el rechazo de lectura anónima de `organizations`; falta usuarios autenticados, dos empresas y las funciones RPC.

## Frontend
Verificado en Windows por el responsable (reportado el 27/12/2026).

| Comprobación | Resultado |
|---|---|
| ESLint | Sin errores |
| TypeScript | Sin errores |
| Vitest | 6/6 en 2 archivos |
| Compilación | Correcta (74 módulos, 1,59 s) |
| Autenticación (localhost) | Correcto |
| Confirmación de correo | Activada |
| Lectura de `organizations` sin sesión | Rechazada |

Vitest usa respuestas fabricadas. Las tres últimas filas son respuestas reales, pero no prueban el aislamiento entre empresas ni las funciones RPC.

Pendiente: GitHub Actions, Netlify y diagnóstico en producción.

## Concurrencia (manual, dos sesiones)
Solo en el proyecto de desarrollo, después de 0002. Las pruebas de un archivo no pueden comprobar bloqueos.
Usa dos pestañas del SQL Editor (o dos ventanas `psql` con la cadena **Session pooler**).
En cada caso ejecuta el bloque de la sesión 1 y, antes de 20 s, el de la sesión 2.

### Preparación (una vez)
```sql
begin;
insert into auth.users (id, email, email_confirmed_at) values
 ('00000000-0000-4000-8000-000000000001','c-owner@test.invalid',now()),
 ('00000000-0000-4000-8000-000000000002','c-admin@test.invalid',now()),
 ('00000000-0000-4000-8000-000000000003','c-inv@test.invalid',now());
insert into public.organizations (id,name,slug,created_by) values
 ('00000000-0000-4000-8000-0000000000aa','Concurrencia','concurrencia-test','00000000-0000-4000-8000-000000000001');
insert into public.organization_members (organization_id,user_id,role) values
 ('00000000-0000-4000-8000-0000000000aa','00000000-0000-4000-8000-000000000001','owner'),
 ('00000000-0000-4000-8000-0000000000aa','00000000-0000-4000-8000-000000000002','admin');
insert into public.organization_invitations (id,organization_id,email,role,invited_by,token_hash) values
 ('00000000-0000-4000-8000-0000000000bb','00000000-0000-4000-8000-0000000000aa','c-inv@test.invalid','seller',
  '00000000-0000-4000-8000-000000000001', encode(sha256(convert_to('codigo-concurrencia','UTF8')),'hex'));
commit;
```

### Caso A: orden de bloqueos (sin deadlock)
Sesión 1 (imita a `invite_member`: empresa y luego invitación):
```sql
begin;
select 1 from public.organizations where id='00000000-0000-4000-8000-0000000000aa' for no key update;
select pg_sleep(20);
select 1 from public.organization_invitations where id='00000000-0000-4000-8000-0000000000bb' for update;
rollback;
```
Sesión 2:
```sql
begin;
select set_config('request.jwt.claims','{"sub":"00000000-0000-4000-8000-000000000003","role":"authenticated"}',true);
set local role authenticated;
select public.accept_invitation('codigo-concurrencia');
rollback;
```
Esperado: la sesión 2 espera; ambas terminan sin error. Falla si aparece `deadlock detected`.

### Caso B: empresa suspendida durante la espera
Sesión 1:
```sql
begin;
update public.organizations set status='suspended' where id='00000000-0000-4000-8000-0000000000aa';
select pg_sleep(20);
commit;
```
Sesión 2:
```sql
begin;
select set_config('request.jwt.claims','{"sub":"00000000-0000-4000-8000-000000000002","role":"authenticated"}',true);
set local role authenticated;
select public.invite_member('00000000-0000-4000-8000-0000000000aa','nuevo@test.invalid','seller');
rollback;
```
Esperado: la sesión 2 espera y termina con `No autorizado.`
Restaurar: `update public.organizations set status='active' where id='00000000-0000-4000-8000-0000000000aa';`

### Caso C: la invitación cambia mientras se intenta revocar
Sesión 1 (el owner la eleva a admin):
```sql
begin;
select set_config('request.jwt.claims','{"sub":"00000000-0000-4000-8000-000000000001","role":"authenticated"}',true);
set local role authenticated;
select public.invite_member('00000000-0000-4000-8000-0000000000aa','c-inv@test.invalid','admin');
select pg_sleep(20);
commit;
```
Sesión 2 (el admin intenta revocarla):
```sql
begin;
select set_config('request.jwt.claims','{"sub":"00000000-0000-4000-8000-000000000002","role":"authenticated"}',true);
set local role authenticated;
select public.revoke_invitation('00000000-0000-4000-8000-0000000000bb');
rollback;
```
Esperado: la sesión 2 espera y termina con `Tu rol no permite gestionar ese rol.`

Si la sesión 2 responde de inmediato, no se solaparon: repite el caso.

### Limpieza
Los registros de auditoría de estas pruebas permanecen, porque son inmutables.
```sql
begin;
delete from public.organizations where id='00000000-0000-4000-8000-0000000000aa';
delete from auth.users where id in ('00000000-0000-4000-8000-000000000001',
 '00000000-0000-4000-8000-000000000002','00000000-0000-4000-8000-000000000003');
commit;
```
