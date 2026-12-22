import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ChevronRight } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type CheckDetail, type DraftSummary, getJson } from '../api/client'
import { ActivationCard } from '../chat/ActivationCard'
import type { Decision } from '../chat/conversation'
import { formatTime } from '../chat/resultText'
import { AdvisoryIds } from './AdvisoryIds'
import { CHECK_LISTS } from './checkLists'
import { decideCheck } from './decideCheck'
import { tally } from './tally'
import { Problem } from '../common/Problem'

/**
 * One draft in the list, and once opened the card an administrator decides on it with. The name
 * and the ids come from the model and are shown as text (SEC-06). `onDecided` is told what the
 * decision came to, as the draft then leaves the list.
 */
export function DraftRow({ draft, onDecided }: { draft: DraftSummary; onDecided: (notice: string) => void }) {
  const { t, i18n } = useTranslation()
  const client = useQueryClient()
  const [open, setOpen] = useState(false)
  const { name, version } = draft
  const detail = useQuery({
    queryKey: ['check', name, version],
    queryFn: () => getJson<CheckDetail>(`/api/checks/${encodeURIComponent(name)}/${version}`),
    enabled: open,
  })

  async function decide(decision: Decision) {
    await decideCheck(name, version, decision)
    onDecided(
      decision.kind === 'server'
        ? t('checks.applied.server', { name, version, server: decision.server })
        : t(decision.kind === 'all' ? 'checks.applied.all' : 'drafts.dismissed', { name, version }),
    )
    await client.invalidateQueries({ queryKey: CHECK_LISTS })
  }

  return (
    <li className="server-row" aria-label={t('checks.row', { name, version })}>
      <div className="server-head">
        <div className="server-id">
          <code className="server-name">{name}</code>
          <span className="server-target">{t('checks.version', { version })}</span>
        </div>
        <span className={`classification-status ${draft.needed ? '' : 'classification-status-decided'}`}>
          {draft.needed ? t('drafts.untried') : t('drafts.tried')}
        </span>
      </div>
      <dl className="classification-facts">
        <div>
          <dt>{t('checks.advisories')}</dt>
          <dd>
            <AdvisoryIds ids={draft.advisories} />
          </dd>
        </div>
        <div>
          <dt>{t('drafts.verdicts')}</dt>
          <dd>{tally(draft.verdicts, t) || t('drafts.noVerdicts')}</dd>
        </div>
        <div>
          <dt>{t('drafts.writtenAt')}</dt>
          <dd>{formatTime(draft.written_at, i18n.language)}</dd>
        </div>
        <div>
          <dt>{t('drafts.writtenBy')}</dt>
          <dd>{draft.written_by ?? t('drafts.automatic')}</dd>
        </div>
      </dl>
      <details className="server-key" onToggle={(event) => setOpen(event.currentTarget.open)}>
        <summary>
          <ChevronRight size={15} className="ask-chevron" aria-hidden="true" />
          {t('drafts.review')}
        </summary>
        {detail.data ? (
          <ActivationCard
            request={{ id: `${name}/${version}`, type: 'activation', check: name, version, source: detail.data.source }}
            decision="pending"
            onDecide={decide}
          />
        ) : detail.isError ? (
          <Problem title={t('checks.detailFailed')} error={detail.error} onRetry={() => detail.refetch()} retrying={detail.isFetching} />
        ) : (
          <p className="server-key-lead">{t('checks.detailLoading')}</p>
        )}
      </details>
    </li>
  )
}
