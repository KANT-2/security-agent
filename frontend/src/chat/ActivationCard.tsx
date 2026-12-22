import { useQuery } from '@tanstack/react-query'
import { Ban, CircleCheck, Clock, ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { type CheckDetail, type CheckTrials, getJson, type ServerSummary } from '../api/client'
import type { ActivationRequest } from '../api/events'
import { CheckContent } from '../checks/CheckContent'
import { TryCheck } from '../checks/TryCheck'
import { trialsKey } from '../checks/trialsKey'
import type { Decision } from './conversation'
import { Problem } from '../common/Problem'
import { asError } from '../common/asError'

interface Props {
  request: ActivationRequest
  decision: Decision | 'pending' | 'skipped'
  onDecide: (decision: Decision) => Promise<void>
  /** Whether the user is an administrator: only they decide; others see it waiting (WEB-01). */
  canDecide?: boolean
}

/**
 * A check the model wrote, asking the administrator to apply it (SRV-04). The code is open while
 * the request waits; once decided, the card keeps only the outcome. The code is compared with the
 * version in use, which applying this one replaces, and the check cannot be applied before that
 * and the examples are on the screen, and before an administrator saw its verdict on a server. The
 * server refuses it too. The administrator chooses the server, not the model. The decision is saved
 * through the check API before the conversation goes on.
 */
export function ActivationCard({ request, decision, onDecide, canDecide = true }: Props) {
  const { t } = useTranslation()
  const { check, version } = request
  const pending = decision === 'pending'
  const deciding = pending && canDecide
  const detail = useQuery({
    queryKey: ['check', check, version],
    queryFn: () => getJson<CheckDetail>(`/api/checks/${encodeURIComponent(check)}/${version}`),
  })
  const servers = useQuery({
    queryKey: ['servers'],
    queryFn: () => getJson<ServerSummary[]>('/api/servers'),
    enabled: deciding,
  })
  const seen = useQuery({
    queryKey: trialsKey(check, version),
    queryFn: () => getJson<CheckTrials>(`/api/checks/${encodeURIComponent(check)}/${version}/trials`),
    enabled: deciding,
  })
  const [chosen, setChosen] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<Error | null>(null)

  async function decide(next: Decision) {
    setSaving(true)
    setError(null)
    try {
      await onDecide(next)
    } catch (e) {
      setError(asError(e))
    } finally {
      setSaving(false)
    }
  }

  const names = servers.data?.map((each) => each.name) ?? []
  const server = names.length === 1 ? names[0] : chosen
  const ready = !saving && detail.data !== undefined && seen.data?.needed === false
  const unread = detail.error ?? (deciding ? (servers.error ?? seen.error) : null)
  return (
    <article className="ask" aria-label={t('activation.label', { check, version })}>
      <header className="ask-head">
        <span className="ask-icon" aria-hidden="true">
          <ShieldCheck size={18} />
        </span>
        {/* The check's name comes from the model: it is given as the content of a component,
            never as a Trans value, so it stays plain text (SEC-06). */}
        <div className="ask-title">
          <h3>
            <Trans i18nKey="activation.title" values={{ version }} components={{ check: <code>{check}</code> }} />
          </h3>
          <p>
            {t('activation.summary')}
          </p>
        </div>
      </header>

      <CheckContent source={request.source} detail={detail.data} open={pending} />
      {unread && <Problem title={t('activation.detailFailed')} error={unread} onRetry={() => Promise.all([detail.refetch(), servers.refetch(), seen.refetch()])} />}

      {deciding && servers.data && seen.data && (
        <TryCheck check={check} version={version} servers={names} server={server} onChoose={setChosen} seen={seen.data} />
      )}

      <footer className="ask-actions">
        {pending && !canDecide ? (
          <p className="ask-outcome ask-outcome-waiting">
            <Clock size={16} aria-hidden="true" />
            {t('activation.adminDecides')}
          </p>
        ) : pending ? (
          <>
            <button type="button" className="button" disabled={!ready} onClick={() => decide({ kind: 'all' })}>
              {t('activation.applyAll')}
            </button>
            {server && (
              <button type="button" className="button" disabled={!ready} onClick={() => decide({ kind: 'server', server })}>
                {t('activation.applyServer', { server })}
              </button>
            )}
            <button type="button" className="button button-quiet" disabled={saving} onClick={() => decide({ kind: 'dismissed' })}>
              {t('activation.dismiss')}
            </button>
            {seen.data?.needed && <p className="ask-needed">{t('activation.try.needed')}</p>}
          </>
        ) : (
          <Outcome decision={decision} />
        )}
        {error && (
          <Problem title={t('activation.saveFailed')} error={error} />
        )}
      </footer>
    </article>
  )
}

function Outcome({ decision }: { decision: Decision | 'skipped' }) {
  const { t } = useTranslation()
  if (decision === 'skipped') {
    return (
      <p className="ask-outcome ask-outcome-waiting">
        <Clock size={16} aria-hidden="true" />
        {t('activation.outcome.skipped')}
      </p>
    )
  }
  if (decision.kind === 'dismissed') {
    return (
      <p className="ask-outcome ask-outcome-dismissed">
        <Ban size={16} aria-hidden="true" />
        {t('activation.outcome.dismissed')}
      </p>
    )
  }
  return (
    <p className="ask-outcome ask-outcome-applied">
      <CircleCheck size={16} aria-hidden="true" />
      {decision.kind === 'all' ? t('activation.outcome.all') : t('activation.outcome.server', { server: decision.server })}
    </p>
  )
}
