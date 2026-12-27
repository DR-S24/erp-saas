import { readEnv } from '../../lib/env'
import { createSupabase } from '../../lib/supabase/client'
import { checkAuth, interpretDatabase, type Check } from './checks'

export async function runChecks(): Promise<Check[]> {
  try {
    const env = readEnv(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY)
    const [auth, db] = await Promise.all([
      checkAuth(env),
      createSupabase(env).from('organizations').select('id').limit(1),
    ])
    return [...auth, interpretDatabase(db.error)]
  } catch (e) {
    return [{ name: 'Configuración', status: 'error', detail: e instanceof Error ? e.message : 'Error desconocido.' }]
  }
}
