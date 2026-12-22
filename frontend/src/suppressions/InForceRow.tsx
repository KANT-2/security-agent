import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type LoweringSummary, postEmpty, type SuppressionSummary } from '../api/client'
import { SeverityTag } from '../chat/SeverityTag'
import { formatDate, SUPPRESSION_LISTS } from './suppressionLists'
import { Problem } from '../common/Problem'
import { asError } from '../common/asError'
import { askConfirm } from '../common/askConfirm'

interface Props {
  suppression: SuppressionSummary | LoweringSummary
  onDecided: (notice: string) => void
}

/** One hidden result or lowered severity: where, why, until when and by whom, and ending it before its date. */
export function InForceRow({ suppression, onDecided }: Props) {
  const { t, i18n } = useTranslation()
  const client = useQueryClient()
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<Error | null>(null)
  const { id, kind, target, servers } = suppression
  const lowered = 'severity' in suppression ? suppression : null
  const words = lowered ? 'suppressions.lowered' : 'suppressions.inForce'

  async function revoke() {
    if (!(await askConfirm(t(`${words}.confirmRevoke`, { target, servers: servers.join(', ') }), t(`${words}.revoke`)))) return
    setSaving(true)
    setError(null)
    try {
      await postEmpty(`/api/suppressions/${id}/revoke`)
      onDecided(t(`${words}.revoked`, { target }))
      await client.invalidateQueries({ queryKey: SUPPRESSION_LISTS })
    } catch (e) {
      setError(asError(e))
    } finally {
      setSaving(false)
    }
  }

  return (
    <li className="server-row" aria-label={target}>
      <div className="server-head">
        <div className="server-id">
          <code className="server-name">{target}</code>
          <span className="server-target">{t(`suppressions.kind.${kind}`)}</span>
        </div>
        <button
          type="button"
          className="button"
          disabled={saving}
          aria-label={t(`${words}.revokeOf`, { target })}
          onClick={() => void revoke()}
        >
          {t(`${words}.revoke`)}
        </button>
      </div>
      <dl className="classification-facts">
        {lowered && (
          <div>
            <dt>{t('severity.title')}</dt>
            <dd>
              <SeverityTag severity={lowered.severity} loweredFrom={lowered.lowered_from} />
            </dd>
          </div>
        )}
        <div>
          <dt>{t('suppressions.servers')}</dt>
          <dd>{servers.join(', ')}</dd>
        </div>
        <div>
          <dt>{t('suppressions.reason')}</dt>
          <dd className="suppression-reason">{suppression.reason}</dd>
        </div>
        <div>
          <dt>{t('suppressions.inForce.until')}</dt>
          <dd>{formatDate(suppression.expires_at, i18n.language)}</dd>
        </div>
        <div>
          <dt>{t(`${words}.by`)}</dt>
          <dd>{t('suppressions.inForce.byAt', { login: suppression.created_by, at: formatDate(suppression.created_at, i18n.language) })}</dd>
        </div>
      </dl>
      {error && (
        <Problem title={t(`${words}.revokeFailed`)} error={error} />
      )}
    </li>
  )
}
