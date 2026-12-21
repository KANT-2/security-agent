import { useQueryClient } from '@tanstack/react-query'
import { type FormEvent, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type OpenResultSummary, postJson, type SuppressionSummary } from '../api/client'
import { daysFromNow, formatDate, MAX_DAYS, SUPPRESSION_LISTS } from './suppressionLists'

interface Props {
  result: OpenResultSummary
  onDecided: (notice: string) => void
}

/**
 * Hiding a result on the servers picked, with why and for how many days (AGT-04).
 *
 * With several servers none is picked at first, so a result is hidden only where someone meant
 * it. A malicious package is asked about once more.
 */
export function SuppressForm({ result, onDecided }: Props) {
  const { t, i18n } = useTranslation()
  const client = useQueryClient()
  const { kind, target, malicious, servers } = result
  const [picked, setPicked] = useState<string[]>([])
  const [reason, setReason] = useState('')
  const [days, setDays] = useState('30')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const reasonId = useId()
  const daysId = useId()
  const hintId = useId()

  // The servers can change while the form is open: only those still in the row are sent.
  const chosen = servers.length === 1 ? servers : servers.filter((each) => picked.includes(each))
  const length = Number(days)
  const valid = Number.isInteger(length) && length >= 1 && length <= MAX_DAYS
  const ready = !saving && chosen.length > 0 && reason.trim() !== '' && valid

  async function suppress(event: FormEvent) {
    event.preventDefault()
    if (!ready) return
    if (malicious && !window.confirm(t('suppressions.form.confirmMalicious', { target, servers: chosen.join(', ') }))) return
    setSaving(true)
    setError(null)
    try {
      const made = await postJson<SuppressionSummary>('/api/suppressions', { kind, target, servers: chosen, reason: reason.trim(), days: length })
      onDecided(
        t('suppressions.form.done', {
          target,
          servers: made.servers.join(', '),
          until: formatDate(made.expires_at, i18n.language),
        }),
      )
      setPicked([])
      setReason('')
      await client.invalidateQueries({ queryKey: SUPPRESSION_LISTS })
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setSaving(false)
    }
  }

  return (
    <form className="suppression-form" aria-label={t('suppressions.form.label', { target })} onSubmit={(event) => void suppress(event)}>
      {servers.length > 1 && (
        <fieldset disabled={saving}>
          <legend>{t('suppressions.form.servers')}</legend>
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
        {valid ? t('suppressions.form.until', { until: formatDate(daysFromNow(length), i18n.language) }) : t('suppressions.form.daysLimit', { max: MAX_DAYS })}
      </p>
      <button type="submit" className="button button-primary" disabled={!ready}>
        {t(saving ? 'suppressions.form.saving' : 'suppressions.form.submit')}
      </button>
      {error && (
        <p role="alert" className="page-error">
          {t('suppressions.form.failed', { reason: error })}
        </p>
      )}
    </form>
  )
}
