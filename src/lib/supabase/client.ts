import { createClient } from '@supabase/supabase-js'
import type { SupabaseEnv } from '../env'

export const createSupabase = ({ url, key }: SupabaseEnv) => createClient(url, key)
