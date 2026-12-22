import { useQuery } from '@tanstack/react-query'
import { ChevronRight } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type CheckDetail, getJson, type InUseSummary } from '../api/client'
import { AdvisoryIds } from './AdvisoryIds'
import { CheckContent } from './CheckContent'
import { InUseControls } from './InUseControls'
import { someNames } from '../common/someNames'
import { Problem } from '../common/Problem'

interface Props {
  check: InUseSummary
  /** The other versions of the check in use. */
  others: InUseSummary[]
  onDecided: (notice: string) => void
}

/** One version in use, and once opened its source and where an administrator can change that. */
export function InUseRow({ check, others, onDecided }: Props) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const { name, version, servers, replaced } = check
  const detail = useQuery({
    queryKey: ['check', name, version],
    queryFn: () => getJson<CheckDetail>(`/api/checks/${encodeURIComponent(name)}/${version}`),
    enabled: open,
  })
  const waiting = Object.entries(replaced)
  const byAdmin = check.author === 'admin'
  return (
    <li className="server-row" aria-label={t('checks.row', { name, version })}>
      <div className="server-head">
        <div className="server-id">
          <code className="server-name">{name}</code>
          <span className="server-target">{t('checks.version', { version })}</span>
        </div>
        {byAdmin && <span className="classification-status">{t('inUse.byAdmin')}</span>}
      </div>
      <dl className="classification-facts">
        <div>
          <dt>{t('checks.advisories')}</dt>
          <dd>
            <AdvisoryIds ids={check.advisories} />
          </dd>
        </div>
        <div>
          <dt>{t('inUse.servers')}</dt>
          <dd>{someNames(servers) || t('inUse.noServers')}</dd>
        </div>
        <div>
          <dt>{t('inUse.foundOn')}</dt>
          <dd>{someNames(check.found_on) || t('inUse.noServers')}</dd>
        </div>
        {waiting.length > 0 && (
          <div>
            <dt>{t('inUse.replaced')}</dt>
            <dd>{someNames(waiting.map(([server, newer]) => t('inUse.replacedBy', { server, version: newer })))}</dd>
          </div>
        )}
      </dl>
      <details className="server-key" onToggle={(event) => setOpen(event.currentTarget.open)}>
        <summary>
          <ChevronRight size={15} className="ask-chevron" aria-hidden="true" />
          {t(byAdmin ? 'inUse.read' : 'inUse.manage')}
        </summary>
        {detail.data ? (
          <article className="ask check-in-use" aria-label={t('checks.row', { name, version })}>
            <CheckContent source={detail.data.source} detail={detail.data} open compare={false} />
            {byAdmin ? (
              <p className="ask-note">{t('inUse.always')}</p>
            ) : (
              <InUseControls check={check} others={others} onDecided={onDecided} />
            )}
          </article>
        ) : detail.isError ? (
          <Problem title={t('checks.detailFailed')} error={detail.error} onRetry={() => detail.refetch()} retrying={detail.isFetching} />
        ) : (
          <p className="server-key-lead">{t('checks.detailLoading')}</p>
        )}
      </details>
    </li>
  )
}
