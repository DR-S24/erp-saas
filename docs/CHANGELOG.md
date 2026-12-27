# Changelog

## Sin publicar
### Dependencias de desarrollo (verificadas en Windows)
- Vitest 5.1.2, ESLint 10, react-hooks 7.1, typescript-eslint 8.56.
- Node.js 26 fijado en `.nvmrc`.
- esbuild 0.25.12 autorizado.
- Resultado: auditorías en 0, `check` correcto y conexión real validada en localhost.
### Fase 2 (verificada localmente)
- React, TypeScript, Vite, Tailwind, ESLint, Vitest, Netlify y CI.
- Cliente Supabase, bloqueo de claves privadas y pantalla de conexión.

### Validación de base de datos
- Ejecutadas en Supabase por el responsable (reportado el 26/12/2026): 145 correctas de 145, 0 fallidas.
### Seguridad (0002, ejecutada)
- Privilegios mínimos por tabla, columna y función.
- Gestión de miembros solo mediante funciones, con jerarquía de roles.
- Invitaciones con código de un solo uso, correo confirmado y vigencia de 7 días.
- Protección del último owner, auditoría inmutable y suspensión efectiva.
- Límite técnico de empresas configurable: `set_max_organizations_per_user()`.
- Nota en `subscriptions.status` sobre la corrección pendiente de `trial`.

- Orden único de bloqueos y revalidación tras bloquear; revocación con datos actuales.
- Revocación de privilegios también a service_role y CREATE en esquemas.

### Pruebas
- Regresión de revocación, privilegios efectivos y guía manual de concurrencia.
- 145 comprobaciones con mensaje de error esperado, controles positivos y control sin RLS.

### Documentación
- AUDITORIA_0001, SECURITY, DATABASE, TESTING y PROJECT_STATUS.
