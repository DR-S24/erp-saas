# Base de datos

## Tablas
profiles, organizations, organization_members, organization_settings, plans, subscriptions, audit_logs (0001); organization_invitations y private.platform_limits (0002).

## Funciones disponibles para el cliente (RPC)
| Función | Quién |
|---|---|
| create_organization(name, industry) | usuario autenticado, no anónimo |
| invite_member(org, email, role) → código | owner, admin (según jerarquía) |
| set_max_organizations_per_user(n) | solo service_role o SQL Editor |
| revoke_invitation(id) | owner, admin (según jerarquía) |
| my_pending_invitations() / accept_invitation(código) | invitado con correo confirmado |
| set_member_role(org, user, role) | owner, admin |
| set_member_status(org, user, 'active'/'suspended') | owner, admin |

La invitación no envía correo: quien invita entrega el código, que se muestra una sola vez. Vence en 7 días; reinvitar genera otro código.

Límites técnicos en `private.platform_limits`; límites comerciales en `plans.limits`.

## Eliminación de usuarios
No se puede borrar en Auth al único owner activo de una empresa (Supabase mostrará un error de base de datos).
