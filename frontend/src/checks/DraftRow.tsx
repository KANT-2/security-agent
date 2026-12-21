import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ChevronRight } from 'lucide-react'
import { Fragment, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type CheckDetail, type DraftSummary, getJson } from '../api/client'
import { ActivationCard } from '../chat/ActivationCard'
import type { Decision } from '../chat/conversation'
import { formatTime } from '../chat/resultText'
import { decideCheck } from './decideCheck'
import { DRAFTS } from './draftsKey'
import { tally } from './tally'

/**
 * One draft in the list, and once opened the card an administrator decides on it with. The name
 * and the ids come from the model and are shown as text (SEC-06). `onDecided` is told what the
 * decision came to, as the draft then leaves the list.
 */
export function DraftRow({ draft, onDecided }: { draft: DraftSummary; onDecided: (notice: string) => void }) {
  const { t, i18n } = useTranslation()
  const client = useQueryClient()
  const [open, setOpen] = useState(false)
  const { name, version, advisories } = draft
  const detail = useQuery({
    queryKey: ['check', name, version],
    queryFn: () => getJson<CheckDetail>(`/api/checks/${encodeURIComponent(name)}/${version}`),
    enabled: open,
  })

  async function decide(decision: Decision) {
    await decideCheck(name, version, decision)
    onDecided(
      decision.kind === 'server'
        ? t('drafts.decided.server', { name, version, server: decision.server })
        : t(`drafts.decided.${decision.kind}`, { name, version }),
    )
    await client.invalidateQueries({ queryKey: DRAFTS })
  }

  return (
    <li className="server-row" aria-label={t('drafts.row', { name, version })}>
      <div className="server-head">
        <div className="server-id">
          <code className="server-name">{name}</code>
          <span className="server-target">{t('drafts.version', { version })}</span>
        </div>
        <span className={`classification-status ${draft.needed ? '' : 'classification-status-decided'}`}>
          {draft.needed ? t('drafts.untried') : t('drafts.tried')}
        </span>
      </div>
      <dl className="classification-facts">
        <div>
          <dt>{t('drafts.advisories')}</dt>
          <dd>
            {advisories.length === 0
              ? t('drafts.noAdvisories')
              : advisories.map((id, i) => (
                  <Fragment key={id}>
                    {i > 0 && ', '}
                    <code>{id}</code>
                  </Fragment>
                ))}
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
          <p role="alert" className="ask-error">
            {t('drafts.detailFailed', { reason: detail.error.message })}
          </p>
        ) : (
          <p className="server-key-lead">{t('drafts.detailLoading')}</p>
        )}
      </details>
    </li>
  )
}
