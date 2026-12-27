# Auditoría de 0001_multiempresa_foundation.sql

Método: revisión de código. No se ejecutó contra una base de datos.
No encontré una lectura directa de datos entre empresas en 0001.

| ID | Nivel | Afecta | Problema y escenario | Impacto | Solución en 0002 |
|---|---|---|---|---|---|
| C1 | Crítico | organizations (UPDATE) | Owner/admin puede modificar todas las columnas: una empresa suspendida por no pago se reactiva sola con `status='active'`; también altera `created_by`, `slug`, moneda | Evasión de la suspensión, datos falsificados | UPDATE solo en name, industry, timezone; trigger |
| A1 | Alto | is_org_member, has_org_role | No miran `organizations.status` | Empresas suspendidas o cerradas siguen operando | Exigen empresa activa |
| A2 | Alto | members_insert_admins | Un admin agrega como `active` a cualquier user_id, incluso como admin | Membresías sin consentimiento, admins no autorizados | Sin INSERT directo; invitaciones con aceptación |
| A3 | Alto | members_update_admins | Un admin degrada o suspende a otros admins y puede cambiar `user_id` u `organization_id` | Toma de control, reasignación de membresías | Sin UPDATE directo; funciones con jerarquía; columnas inmutables |
| A4 | Alto (según proyecto) | Privilegios por defecto | En proyectos con los privilegios antiguos, anon/authenticated reciben ALL; RLS no cubre TRUNCATE | Si falla una política no hay segunda barrera | REVOKE total y GRANT explícito |
| M1 | Medio | profiles | El usuario puede escribir cualquier `email` | Suplantación en pantallas internas | Solo full_name, phone, avatar_url; correo sincronizado con Auth |
| M2 | Medio | organization_members | El último owner no está protegido ante service_role o borrado del usuario | Empresa sin dueño | Trigger guard_member |
| M3 | Medio | audit_logs | No registra cambios de rol, configuración ni suscripción; un proceso privilegiado puede editarla | Sin trazabilidad confiable | Auditoría por triggers e inmutabilidad |
| M4 | Medio | create_organization | Creación ilimitada de empresas | Abuso de recursos | Tope técnico de 5 por cuenta (aprobado), configurable desde el backend |
| M5 | Medio | Funciones | `revoke from public` no quita concesiones explícitas a anon | Superficie anónima innecesaria | Revocación por rol |
| M6 | Medio | service_role | Sin GRANT explícito; en proyectos nuevos no podría administrar las tablas | Fallos en el backend | GRANT explícito |
| B1 | Bajo | create_organization | El slug pierde tildes y ñ | Slugs ilegibles | Transliteración |
| B2 | Bajo | members_select_same_org | Todo miembro ve roles y estados de todos | Exposición innecesaria | Solo owner/admin ven la lista |
| B3 | Bajo | plans_select_active | El cliente no puede leer su plan si se desactiva | Error funcional | Lectura del plan contratado |
| B4 | Bajo | settings, subscriptions | `organization_id` modificable, sin límite de tamaño | Incoherencias | Trigger y restricciones |


## Revisión del diseño de 0002
| ID | Nivel | Riesgo | Solución |
|---|---|---|---|
| R1 | Alto | Con "Confirm email" desactivado, Supabase marca como confirmado un correo ajeno; quien lo registre podría aceptar la invitación | Aceptar exige además un código secreto (solo se guarda su hash), de un solo uso y con vigencia de 7 días |
| R2 | Medio | Pruebas que pasaban por la razón equivocada (cualquier 42501, tablas vacías, fallo al cambiar de rol) | Se compara código y mensaje, hay controles positivos y un control sin RLS |
| R3 | Medio | accept_invitation bloqueaba en orden inverso a invite_member (deadlock) | Orden único de bloqueos |
| R4 | Medio | Estado de la empresa no revalidado tras esperar el bloqueo | lock_manager revalida |
| R5 | Medio | revoke_invitation decidía con el rol leído antes de bloquear | Releer con bloqueo |

"Confirm email" debe seguir activado: el código es una segunda barrera, no un reemplazo.

## No resuelto
- **Corregir antes de implementar facturación:** `subscriptions.status` tiene por defecto `trial`, pero el período inicial de 30 días es pagado ($14.990 CLP), no una prueba gratuita. Revisar estado, valor por defecto y `trial_ends_at` en una migración posterior.
- Transferencia segura de propiedad: pendiente.
- MFA y límites comerciales por plan: pendientes.
- create_organization no es idempotente: dos envíos crean dos empresas (hasta el tope).
- Sin límite de frecuencia para invitaciones.
- Exportación de datos para empresas suspendidas: por definir.
- Concurrencia no probada (requiere dos sesiones).
- Costos ocultos al vendedor: se resolverá al crear productos, con tablas o vistas separadas.
- `organization_members.invited_by` (de 0001) no tiene regla de borrado: no se podrá eliminar en Auth a un usuario que invitó a otros miembros. Usar suspensión. Revisar después la eliminación de usuarios y la conservación de sus relaciones históricas en auditoría.
- Las pruebas no cubren la sincronización del correo ni el borrado de usuarios.
