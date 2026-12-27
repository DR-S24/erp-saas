export interface SupabaseEnv { url: string; key: string }

/** Devuelve un mensaje si la clave es privada y no puede llegar al navegador. */
export function secretKeyProblem(key: string | undefined): string | null {
  const message = 'La clave configurada es privada. Usa la clave "publishable".'
  const value = key?.trim() ?? ''
  if (value.startsWith('sb_secret_')) return message
  const payload = value.split('.')[1]
  if (!payload) return null
  try {
    const data = JSON.parse(atob(payload.replace(/-/g, '+').replace(/_/g, '/'))) as { role?: string }
    return data.role === 'service_role' ? message : null
  } catch {
    return null
  }
}

export function readEnv(url: string | undefined, key: string | undefined): SupabaseEnv {
  const u = url?.trim().replace(/\/+$/, '')
  const k = key?.trim()
  if (!u || !k || u.includes('TU-PROYECTO') || k.startsWith('TU_')) {
    throw new Error('Completa VITE_SUPABASE_URL y VITE_SUPABASE_PUBLISHABLE_KEY en .env.local.')
  }
  if (!u.startsWith('https://')) throw new Error('La URL de Supabase debe comenzar con https://')
  const problem = secretKeyProblem(k)
  if (problem) throw new Error(problem)
  return { url: u, key: k }
}
