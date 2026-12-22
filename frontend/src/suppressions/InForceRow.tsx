import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { postEmpty } from '../api/client'
import { Fold } from '../chat/Fold'
import { SeverityTag } from '../chat/SeverityTag'
import { formatDate, SUPPRESSION_LISTS } from './suppressionLists'
import { someNames } from '../common/someNames'
import type { Decided } from './decisions'
import { Problem } from '../common/Problem'
import { asError } from '../common/asError'
import { askConfirm } from '../common/askConfirm'

interface Props {
  decision: Decided
  onDecided: (notice: string) => void
}

/** One hidden result or lowered severity: where, why, until when and by whom, and ending it before its date. */
export function InForceRow({ decision, onDecided }: Props) {
  const { t, i18n } = useTranslation()
  const client = useQueryClient()
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<Error | null>(null)
  const suppression = decision.first
  const { kind, servers } = suppression
  const targets = decision.rows.map((row) => row.target)
  const target = targets.length > 1 ? t('suppressions.several', { target: targets[0], n: targets.length - 1 }) : targets[0]
  const lowered = 'severity' in suppression ? suppression : null
  const words = lowered ? 'suppressions.lowered' : 'suppressions.inForce'

  async function revoke() {
    if (!(await askConfirm(t(`${words}.confirmRevoke`, { target, servers: someNames(servers) }), t(`${words}.revoke`)))) return
    setSaving(true)
    setError(null)
    try {
      if (targets.length === 1) await postEmpty(`/api/suppressions/${suppression.id}/revoke`)
      // All of one decision, in one step: some of it would leave the rest hidden unseen.
      else await postEmpty('/api/suppressions/revoke', { ids: decision.rows.map((row) => row.id) })
      onDecided(t(`${words}.revoked`, { target }))
      await Promise.all([SUPPRESSION_LISTS, ['overview'], ['server-fixes'], ['server-results']].map((queryKey) => client.invalidateQueries({ queryKey })))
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
          <dd>{someNames(servers)}</dd>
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
      {targets.length > 1 && (
        <Fold label={t('suppressions.targets', { n: targets.length })}>{() => <p className="fix-advisories">{targets.join(', ')}</p>}</Fold>
      )}
      {error && (
        <Problem title={t(`${words}.revokeFailed`)} error={error} />
      )}
    </li>
  )
}
