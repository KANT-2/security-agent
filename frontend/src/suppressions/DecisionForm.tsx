import { useQueryClient } from '@tanstack/react-query'
import { type FormEvent, type ReactNode, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { postJson, type SuppressionSummary } from '../api/client'
import { daysFromNow, formatDate, MAX_DAYS, SUPPRESSION_LISTS } from './suppressionLists'
import { Problem } from '../common/Problem'
import { asError } from '../common/asError'
import { askConfirm } from '../common/askConfirm'

/** The part of ko.json with the words of the form: hiding a result, or lowering a severity. */
type Words = 'suppressions.form' | 'suppressions.lower'

interface Props {
  words: Words
  target: string
  /** Where it can be decided on. */
  servers: string[]
  path: string
  /** What is sent besides the servers, the reason and the days. */
  body: Record<string, unknown>
  /** Asked before saving, if it needs asking. */
  confirm?: (servers: string) => string
  /** More to choose, above the reason. */
  children?: ReactNode
  onDecided: (notice: string) => void
}

/**
 * An administrator's decision on a result, on the servers picked, with why and for how many days
 * (AGT-04). With several servers none is picked at first, so it is decided only where someone
 * meant it.
 */
export function DecisionForm({ words, target, servers, path, body, confirm, children, onDecided }: Props) {
  const { t, i18n } = useTranslation()
  const client = useQueryClient()
  const [picked, setPicked] = useState<string[]>([])
  const [reason, setReason] = useState('')
  const [days, setDays] = useState('30')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<Error | null>(null)
  const reasonId = useId()
  const daysId = useId()
  const hintId = useId()

  // The servers can change while the form is open: only those still in the row are sent.
  const chosen = servers.length === 1 ? servers : servers.filter((each) => picked.includes(each))
  const length = Number(days)
  const valid = Number.isInteger(length) && length >= 1 && length <= MAX_DAYS
  const ready = !saving && chosen.length > 0 && reason.trim() !== '' && valid

  async function decide(event: FormEvent) {
    event.preventDefault()
    if (!ready) return
    if (confirm && !(await askConfirm(confirm(chosen.join(', ')), t(`${words}.submit`)))) return
    setSaving(true)
    setError(null)
    try {
      const made = await postJson<SuppressionSummary>(path, { ...body, target, servers: chosen, reason: reason.trim(), days: length })
      onDecided(t(`${words}.done`, { target, servers: made.servers.join(', '), until: formatDate(made.expires_at, i18n.language) }))
      setPicked([])
      setReason('')
      await client.invalidateQueries({ queryKey: SUPPRESSION_LISTS })
    } catch (e) {
      setError(asError(e))
    } finally {
      setSaving(false)
    }
  }

  return (
    <form className="suppression-form" aria-label={t(`${words}.label`, { target })} onSubmit={(event) => void decide(event)}>
      {servers.length > 1 && (
        <fieldset disabled={saving}>
          <legend>{t(`${words}.servers`)}</legend>
          {servers.map((each) => (
            <label key={each} className="auth-check">
              <input
                type="checkbox"
                checked={chosen.includes(each)}
                onChange={(event) => setPicked(event.target.checked ? [...chosen, each] : chosen.filter((other) => other !== each))}
              />
              {each}
            </label>
          ))}
          {chosen.length < servers.length && (
            <button type="button" className="button button-quiet" onClick={() => setPicked(servers)}>
              {t('suppressions.form.allServers')}
            </button>
          )}
        </fieldset>
      )}
      {children}
      <div className="field-row">
        <div className="field">
          <label htmlFor={reasonId}>{t('suppressions.reason')}</label>
          <input
            id={reasonId}
            autoComplete="off"
            maxLength={1000}
            required
            value={reason}
            disabled={saving}
            onChange={(event) => setReason(event.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor={daysId}>{t('suppressions.form.days')}</label>
          <input
            id={daysId}
            type="number"
            min={1}
            max={MAX_DAYS}
            required
            value={days}
            disabled={saving}
            aria-describedby={hintId}
            onChange={(event) => setDays(event.target.value)}
          />
        </div>
      </div>
      <p id={hintId} className="field-hint">
        {valid ? t(`${words}.until`, { until: formatDate(daysFromNow(length), i18n.language) }) : t('suppressions.form.daysLimit', { max: MAX_DAYS })}
      </p>
      <button type="submit" className="button button-primary" disabled={!ready}>
        {t(saving ? 'suppressions.form.saving' : `${words}.submit`)}
      </button>
      {error && (
        <Problem title={t(`${words}.failed`)} error={error} />
      )}
    </form>
  )
}
