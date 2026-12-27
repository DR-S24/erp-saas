import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv } from 'vite'
import { secretKeyProblem } from './src/lib/env'

export default defineConfig(({ mode }) => {
  // Detiene la compilación antes de publicar una clave privada
  const problem = secretKeyProblem(loadEnv(mode, '.', 'VITE_').VITE_SUPABASE_PUBLISHABLE_KEY)
  if (problem) throw new Error(problem)
  return { plugins: [react()] }
})
