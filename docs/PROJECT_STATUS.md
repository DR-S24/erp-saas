# Estado del proyecto (26/12/2026)

## Última etapa completada
Fase 1: 0001 y 0002 ejecutadas. Ejecutadas en Supabase por el responsable (reportado el 26/12/2026): 145 correctas de 145, 0 fallidas.

## En curso
Fase 2: validación local completada. Verificado en Windows por el responsable (reportado el 27/12/2026).

- Node.js 26.15.1, npm 11.21.3, Vitest 5.1.2, Vite 6.4.6.
- `npm audit` y `npm audit --omit=dev`: 0 vulnerabilidades.
- ESLint y TypeScript sin errores; Vitest 6/6 en 2 archivos; compilación de producción correcta.
- Conexión real en localhost: autenticación, confirmación de correo activada y rechazo de lectura sin sesión.

Falta para cerrar la Fase 2:
- Repositorio privado en GitHub.
- GitHub Actions en verde.
- Despliegue en Netlify con sus variables de entorno.
- Diagnóstico de conexión en producción.

Node.js 26 LTS en local, GitHub Actions y Netlify (en uso local; falta validarlo en los otros dos).

## Migraciones
0001 y 0002 ejecutadas e inmutables. Pendientes: ninguna.

## Pruebas pendientes
- Concurrencia: 3 casos manuales, no ejecutados.
- API HTTP: no probada (salvo lo que verifique la pantalla de conexión).
- Frontend en GitHub Actions y en producción.
- Aislamiento entre dos empresas mediante API HTTP (usuarios autenticados y funciones RPC).

## Decisiones aprobadas
1. Admin gestiona solo manager, seller y viewer; solo el owner gestiona admins.
2. Máximo inicial de 5 empresas por cuenta: límite técnico, configurable desde el backend. No es un límite comercial.
3. Solo owner y admin ven la lista completa de miembros.
4. Invitaciones con vigencia de 7 días.
5. Invitaciones sin correo automático (temporal).

## Decisión técnica aprobada
Aceptar una invitación exige un código secreto que quien invita entrega manualmente.

## Pendientes
- Corregir el estado `trial` antes de la facturación (período inicial pagado: $14.990 CLP).
- Revisar eliminación de usuarios y relaciones históricas de auditoría.
- Transferencia segura de propiedad.
- Rol de superadministrador (hoy el límite se cambia con SQL Editor o service_role).
- Envío de correos de invitación.
- Idempotencia de creación de empresas.
- Límites de frecuencia de invitaciones.
- MFA.

## Decisiones comerciales abiertas
Nombre, marca y dominio; precios definitivos y límites por plan; renovación y conservación de datos; proveedor de pagos; condiciones de soporte.

## Decisiones técnicas abiertas
Valorización de inventario, stock negativo, impuestos, SII y respaldos de producción.

## Próxima tarea
GitHub, Actions y Netlify. La Fase 3 espera validación.
