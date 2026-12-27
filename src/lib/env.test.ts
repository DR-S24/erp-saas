import { describe, expect, it } from 'vitest'
import { readEnv, secretKeyProblem } from './env'

const jwt = (role: string) => `x.${btoa(JSON.stringify({ role }))}.y`

describe('variables de entorno', () => {
  it('rechaza claves privadas', () => {
    expect(secretKeyProblem('sb_secret_abc')).not.toBeNull()
    expect(secretKeyProblem(jwt('service_role'))).not.toBeNull()
  })
  it('acepta claves públicas', () => {
    expect(secretKeyProblem('sb_publishable_abc')).toBeNull()
    expect(secretKeyProblem(jwt('anon'))).toBeNull()
  })
  it('exige valores reales y https', () => {
    expect(() => readEnv(undefined, undefined)).toThrow()
    expect(() => readEnv('http://x.co', 'sb_publishable_a')).toThrow()
    expect(readEnv('https://x.co/', 'sb_publishable_a').url).toBe('https://x.co')
  })
})
