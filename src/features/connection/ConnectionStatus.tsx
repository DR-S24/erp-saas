import { useCallback, useEffect, useState } from 'react'
import type { Check } from './checks'
import { runChecks } from './runChecks'

const labels = { ok: 'Correcto', warn: 'Revisar', error: 'Error' }
const colors = { ok: 'text-emerald-800', warn: 'text-amber-800', error: 'text-red-800' }

export function ConnectionStatus() {
  const [checks, setChecks] = useState<Check[] | null>(null)
  const run = useCallback(() => {
    setChecks(null)
    void runChecks().then(setChecks)
  }, [])
  useEffect(run, [run])

  return (
    <main className="mx-auto max-w-xl p-6 text-slate-900">
      <h1 className="text-2xl font-semibold">Estado de la conexión</h1>
      <ul className="my-6 divide-y divide-slate-200" aria-live="polite">
        {checks === null && <li className="py-3">Comprobando…</li>}
        {checks?.map((c) => (
          <li key={c.name} className="py-3">
            <p className="font-medium">{c.name}: <span className={colors[c.status]}>{labels[c.status]}</span></p>
            <p className="text-sm text-slate-600">{c.detail}</p>
          </li>
        ))}
      </ul>
      <button type="button" onClick={run} disabled={checks === null}
        className="rounded bg-slate-900 px-4 py-2 text-white disabled:opacity-50">
        Volver a comprobar
      </button>
    </main>
  )
}
