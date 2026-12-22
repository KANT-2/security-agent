import { ListChecks } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type CheckSummary, postJson } from '../api/client'
import { Problem } from '../common/Problem'
import { asError } from '../common/asError'

interface Props {
  /** The server just registered. */
  server: string
  /** The checks applied to all servers, which do not reach it on their own (SRV-04). */
  checks: CheckSummary[]
  /** Called with the checks applied, once the administrator has answered. */
  onDone: (applied: CheckSummary[]) => void
}

const key = (check: CheckSummary) => `${check.name}/${check.version}`

/**
 * Asks whether the checks applied to all servers apply to a server registered after them
 * (SRV-04). "All servers" were the servers registered when each was chosen, so none is ticked:
 * the administrator picks them. Each goes through the administrators' activation API, recorded
 * with who chose it, as on the check's own card.
 */
export function OfferChecks({ server, checks, onDone }: Props) {
  const { t } = useTranslation()
  const card = useRef<HTMLElement>(null)
  const [chosen, setChosen] = useState<ReadonlySet<string>>(new Set())
  const [left, setLeft] = useState(checks)
  const [applied, setApplied] = useState<CheckSummary[]>([])
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<{ title: string; error: Error } | null>(null)

  // The card comes below the form, often out of sight.
  useEffect(() => {
    void card.current?.scrollIntoView?.({ block: 'nearest' })
  }, [])

  function toggle(check: CheckSummary, on: boolean) {
    setChosen((current) => {
      const next = new Set(current)
      if (on) next.add(key(check))
      else next.delete(key(check))
      return next
    })
  }

  async function apply() {
    setSaving(true)
    setError(null)
    const done = [...applied]
    for (const check of left.filter((c) => chosen.has(key(c)))) {
      try {
        await postJson(`/api/checks/${encodeURIComponent(check.name)}/${check.version}/activate`, { server })
      } catch (e) {
        // Those applied so far stay applied, and leave the list.
        setApplied(done)
        setLeft((current) => current.filter((c) => !done.includes(c)))
        setError({ title: t('servers.offer.failed', { check: check.name }), error: asError(e) })
        setSaving(false)
        return
      }
      done.push(check)
    }
    onDone(done)
  }

  return (
    <article ref={card} className="ask offer-checks" aria-label={t('servers.offer.label', { name: server })}>
      <header className="ask-head">
        <span className="ask-icon" aria-hidden="true">
          <ListChecks size={18} />
        </span>
        <div className="ask-title">
          <h3>{t('servers.offer.title', { name: server })}</h3>
          <p>{t('servers.offer.summary')}</p>
        </div>
      </header>
      <ul className="offer-list">
        {left.map((check) => (
          <li key={key(check)}>
            <label className="auth-check">
              <input
                type="checkbox"
                checked={chosen.has(key(check))}
                disabled={saving}
                onChange={(event) => toggle(check, event.target.checked)}
              />
              <code>{check.name}</code>{' '}
              <span className="offer-version">{t('servers.offer.version', { version: check.version })}</span>
            </label>
          </li>
        ))}
      </ul>
      {error && (
        <Problem {...error} />
      )}
      <div className="ask-actions">
        <button
          type="button"
          className="button button-primary"
          disabled={saving || !left.some((c) => chosen.has(key(c)))}
          onClick={() => void apply()}
        >
          {saving ? t('servers.offer.applying') : t('servers.offer.apply')}
        </button>
        <button type="button" className="button button-quiet" disabled={saving} onClick={() => onDone(applied)}>
          {t('servers.offer.skip')}
        </button>
      </div>
    </article>
  )
}
