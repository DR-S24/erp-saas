import { describe, expect, it } from 'vitest'
import { checkAuth, interpretDatabase } from './checks'

// Respuestas fabricadas: prueban la interpretación, NO la conexión real
const env = { url: 'https://x.co', key: 'sb_publishable_a' }
const reply = (status: number, body: object) => async () => new Response(JSON.stringify(body), { status })

describe('comprobaciones', () => {
  it('solo el rechazo 42501 es correcto', () => {
    expect(interpretDatabase({ code: '42501', message: '' }).status).toBe('ok')
    expect(interpretDatabase(null).status).toBe('error')
    expect(interpretDatabase({ code: 'PGRST205', message: '' }).status).toBe('error')
  })
  it('advierte si la confirmación de correo no está activa', async () => {
    const result = await checkAuth(env, reply(200, { mailer_autoconfirm: true }))
    expect(result[1]?.status).toBe('warn')
  })
  it('informa una clave rechazada', async () => {
    const result = await checkAuth(env, reply(401, {}))
    expect(result[0]?.status).toBe('error')
  })
})
