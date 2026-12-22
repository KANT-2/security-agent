import { useQueryClient } from '@tanstack/react-query'
import { type FormEvent, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { postJson, type SuppressionsForm, type SuppressionsMade } from '../api/client'
import { askConfirm } from '../common/askConfirm'
import { asError } from '../common/asError'
import { Problem } from '../common/Problem'
import { daysFromNow, formatDate, SUPPRESSION_LISTS } from '../suppressions/suppressionLists'

const DAYS = [7, 30, 90]

interface Props {
  server: string
  /** What the row is called. */
  name: string
  kind: SuppressionsForm['kind']
  targets: string[]
  malicious?: boolean
  onDone: (said: string) => void
  onCancel: () => void
}

/** Hides what one row of a server found, all of it by one decision, for a while and with a reason (AGT-04). */
export function IgnoreForm({ server, name, kind, targets, malicious = false, onDone, onCancel }: Props) {
  const { t, i18n } = useTranslation()
  const client = useQueryClient()
  const [reason, setReason] = useState('')
  const [days, setDays] = useState(30)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<Error | null>(null)
  const id = useId()

  async function save(event: FormEvent) {
    event.preventDefault()
    if (malicious && !(await askConfirm(t('fix.ignore.confirmMalicious', { name }), t('fix.ignore.submit')))) return
    setSaving(true)
    setError(null)
    try {
      const body: SuppressionsForm = { kind, targets, server, reason: reason.trim(), days }
      const made = await postJson<SuppressionsMade>('/api/suppressions/together', body)
      onDone(t('fix.ignore.done', { name, until: formatDate(made.expires_at, i18n.language) }))
      const changed = [['server-fixes', server], ['server-results', server], ['server-history', server], ['overview'], SUPPRESSION_LISTS]
      await Promise.all(changed.map((queryKey) => client.invalidateQueries({ queryKey })))
    } catch (e) {
      setError(asError(e))
      setSaving(false)
    }
  }

  return (
    <form className="ignore-form fix-body" aria-label={t('fix.ignore.label', { name })} onSubmit={(event) => void save(event)}>
      <div className="field">
        <label htmlFor={`${id}-reason`}>{t('fix.ignore.reason')}</label>
        <input
          id={`${id}-reason`}
          autoComplete="off"
          maxLength={1000}
          required
          autoFocus
          value={reason}
          disabled={saving}
          placeholder={t('fix.ignore.reasonExample')}
          onChange={(event) => setReason(event.target.value)}
        />
      </div>
      <div className="field">
        <label htmlFor={`${id}-days`}>{t('fix.ignore.days')}</label>
        <select id={`${id}-days`} value={days} disabled={saving} onChange={(event) => setDays(Number(event.target.value))}>
          {DAYS.map((each) => (
            <option key={each} value={each}>
              {t('fix.ignore.forDays', { n: each })}
            </option>
          ))}
        </select>
      </div>
      <p className="field-hint">{t('fix.ignore.until', { until: formatDate(daysFromNow(days), i18n.language) })}</p>
      <div className="form-actions">
        <button type="submit" className="button button-primary" disabled={saving || !reason.trim()}>
          {t(saving ? 'suppressions.form.saving' : 'fix.ignore.submit')}
        </button>
        <button type="button" className="button button-quiet" disabled={saving} onClick={onCancel}>
          {t('confirm.cancel')}
        </button>
      </div>
      {error && <Problem title={t('fix.ignore.failed')} error={error} />}
    </form>
  )
}
