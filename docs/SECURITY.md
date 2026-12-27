# Seguridad

## Reglas (0002 ejecutada)
- RLS en todas las tablas de `public`; privilegios explícitos por tabla y columna; anon sin acceso.
- Toda tabla nueva necesita GRANT explícito, RLS, políticas y pruebas.
- Membresías solo mediante funciones. Owner gestiona admin/manager/seller/viewer; admin gestiona manager/seller/viewer.
- Empresa suspendida o cerrada: sin operación; owner/admin ven la empresa y la suscripción.
- Aceptar una invitación exige código secreto y correo confirmado.
- Límites técnicos separados de los comerciales y sin acceso desde el navegador.
- Orden de bloqueos: organizations → organization_invitations → organization_members. Revalidar permisos después de bloquear.
- Auditoría inmutable para la API y para service_role (el dueño de la base puede desactivar triggers).
- Funciones SECURITY DEFINER con `search_path = ''` y EXECUTE explícito.

## Configuración obligatoria en Supabase
- Authentication: "Confirm email" activado. Es la primera barrera contra el uso de correos ajenos; el código de invitación es la segunda.
- service_role nunca en el frontend ni en GitHub.

## Riesgos pendientes
Ver "No resuelto" en AUDITORIA_0001.md.

## Validación
Ejecutadas en Supabase por el responsable (reportado el 26/12/2026): 145 correctas de 145, 0 fallidas. No cubren concurrencia ni API HTTP, que siguen pendientes.

## Frontend
- Solo la clave publishable. La compilación falla ante `sb_secret_` o `service_role`.
- `.env.local` no se versiona. Cabeceras CSP en `netlify.toml`.
- La seguridad la aplica PostgreSQL; la interfaz no concede permisos.

## Dependencias
- Detectado: tinypool (GHSA-5gmw-xhrv-c9v3, GHSA-85c8-ppgw-ccpr) y @vitest/mocker (GHSA-82fw-gwwq-j7x9, GHSA-qxg6-89mg-rqv8), solo en desarrollo.
- Corregido con Vitest 5.1.2: `npm audit` 0 vulnerabilidades. Verificado en Windows por el responsable (reportado el 27/12/2026).
- Scripts de instalación: se aprueban uno a uno. No usar `--all` ni `audit fix --force`.

## Variables de entorno
- Las variables `VITE_` quedan visibles en el navegador: solo URL y clave publishable.
- Local en `.env.local` (no versionado); producción en las variables de Netlify.
- Nunca `sb_secret_`, `service_role` ni la contraseña de la base, tampoco en GitHub.

## Alcance pendiente
Sin ejecutar: seguridad integral, concurrencia y aislamiento entre empresas mediante API HTTP.
