import type { SupabaseEnv } from '../../lib/env'

export interface Check { name: string; status: 'ok' | 'warn' | 'error'; detail: string }
export interface DbError { code?: string; message: string }

export async function checkAuth(env: SupabaseEnv, fetchFn: typeof fetch = fetch): Promise<Check[]> {
  const name = 'Autenticación'
  try {
    const res = await fetchFn(`${env.url}/auth/v1/settings`, { headers: { apikey: env.key } })
    if (!res.ok) return [{ name, status: 'error', detail: `Supabase respondió ${res.status}. Revisa la URL y la clave.` }]
    const body = (await res.json()) as { mailer_autoconfirm?: boolean }
    const confirm: Check =
      body.mailer_autoconfirm === false
        ? { name: 'Confirmación de correo', status: 'ok', detail: 'Activada.' }
        : { name: 'Confirmación de correo', status: 'warn', detail: 'No se pudo confirmar que esté activada. Revísalo en Supabase.' }
    return [{ name, status: 'ok', detail: 'El servicio respondió y aceptó la clave.' }, confirm]
  } catch {
    return [{ name, status: 'error', detail: 'No hubo respuesta. Revisa la URL y tu internet.' }]
  }
}

/** Sin sesión, la base DEBE rechazar la lectura de organizations. */
export function interpretDatabase(error: DbError | null): Check {
  const name = 'Base de datos'
  if (error?.code === '42501')
    return { name, status: 'ok', detail: 'La API responde y bloquea la lectura sin sesión.' }
  if (!error)
    return { name, status: 'error', detail: 'La lectura sin sesión fue aceptada. Verifica que 0002 esté aplicada.' }
  if (error.code === 'PGRST205' || error.code === '42P01')
    return { name, status: 'error', detail: 'No existe organizations. ¿Es el proyecto correcto?' }
  return { name, status: 'error', detail: `Respuesta inesperada: ${error.message}` }
}
