import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { postEmpty, type SuppressionSummary } from '../api/client'
import { formatDate, SUPPRESSION_LISTS } from './suppressionLists'

interface Props {
  suppression: SuppressionSummary
  onDecided: (notice: string) => void
}

/** One hidden result: where, why, until when and by whom, and ending it before its date. */
export function InForceRow({ suppression, onDecided }: Props) {
  const { t, i18n } = useTranslation()
  const client = useQueryClient()
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const { id, kind, target, servers } = suppression

  async function revoke() {
    if (!window.confirm(t('suppressions.inForce.confirmRevoke', { target, servers: servers.join(', ') }))) return
    setSaving(true)
    setError(null)
    try {
      await postEmpty(`/api/suppressions/${id}/revoke`)
      onDecided(t('suppressions.inForce.revoked', { target }))
      await client.invalidateQueries({ queryKey: SUPPRESSION_LISTS })
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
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
          aria-label={t('suppressions.inForce.revokeOf', { target })}
          onClick={() => void revoke()}
        >
          {t('suppressions.inForce.revoke')}
        </button>
      </div>
      <dl className="classification-facts">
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
          <dt>{t('suppressions.inForce.by')}</dt>
          <dd>{t('suppressions.inForce.byAt', { login: suppression.created_by, at: formatDate(suppression.created_at, i18n.language) })}</dd>
        </div>
      </dl>
      {error && (
        <p role="alert" className="page-error">
          {t('suppressions.inForce.revokeFailed', { reason: error })}
        </p>
      )}
    </li>
  )
}
