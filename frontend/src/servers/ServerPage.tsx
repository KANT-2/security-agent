import { useQuery } from '@tanstack/react-query'
import { ArrowLeft } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getJson, type ServerSummary, type StoredResults } from '../api/client'
import { formatTime } from '../chat/resultText'
import { SERVER_TABS, serverLink, type ServerTab } from '../chat/useRoute'
import { WorkBar } from '../chat/WorkBar'
import { Problem } from '../common/Problem'
import { CollectedValues } from './CollectedValues'
import { ServerHistoryList } from './ServerHistoryList'
import { ServerResults } from './ServerResults'
import { ServerScanResult } from './ServerScanResult'
import { ServerSettings } from './ServerSettings'
import { useServerScan } from './useServerScan'
import { useWorkConversation } from './useWorkConversation'
import { workAccountQuery } from './workAccountQuery'

interface Props {
  server: string
  tab: ServerTab
  /** The vulnerability a link led to. */
  advisory?: string | null
  onShell?: (server: string) => void
}

/**
 * One server: what to fix on it, its history, what was collected and how the agent gets in. A scan
 * started here goes on when the page is left (#209).
 */
export function ServerPage({ server, tab, advisory = null, onShell }: Props) {
  const { t, i18n } = useTranslation()
  const servers = useQuery({ queryKey: ['servers'], queryFn: () => getJson<ServerSummary[]>('/api/servers') })
  const stored = useQuery({
    queryKey: ['server-results', server],
    queryFn: () => getJson<StoredResults>(`/api/servers/${encodeURIComponent(server)}/results`),
  })
  const account = useQuery(workAccountQuery(server))
  const scan = useServerScan(server)
  const work = useWorkConversation(server, advisory)
  const [unlocking, setUnlocking] = useState(false)
  const registered = servers.data?.find((each) => each.name === server)
  const gone = servers.isSuccess && !registered
  const judged = stored.data?.judged_at
  return (
    <div className="page">
      <div className="page-head page-head-tabs">
        <a className="page-back" href="#/servers">
          <ArrowLeft size={15} aria-hidden="true" />
          {t('servers.title')}
        </a>
        <div className="section-head">
          <h1>{server}</h1>
          {registered && (
            <div className="server-actions">
              {account.data?.user && (
                <>
                  <button
                    type="button"
                    className="button"
                    onClick={() => (account.data.unlocked ? onShell?.(server) : setUnlocking(!unlocking))}
                  >
                    {t('work.shell')}
                  </button>
                  <button type="button" className="button" disabled={work.starting} onClick={() => void work.start()}>
                    {t('servers.work.start')}
                  </button>
                </>
              )}
              <button type="button" className="button button-primary" disabled={scan.busy} onClick={() => void scan.start()}>
                {scan.busy ? t('servers.scan.busy') : t('servers.scan.start')}
              </button>
            </div>
          )}
        </div>
        {judged && <p className="page-lead">{t('servers.judged', { time: formatTime(judged, i18n.language) })}</p>}
        <nav className="tabs" aria-label={t('servers.tabs')}>
          {SERVER_TABS.map((each) => (
            <a key={each} href={serverLink(server, each)} aria-current={each === tab ? 'page' : undefined}>
              {t(`servers.tab.${each}`)}
            </a>
          ))}
        </nav>
      </div>
      {servers.isError && (
        <Problem title={t('servers.failed')} error={servers.error} onRetry={() => servers.refetch()} retrying={servers.isFetching} />
      )}
      {gone && <Problem title={t('servers.notRegistered', { name: server })} />}
      {work.error && <Problem {...work.error} />}
      {unlocking && <WorkBar server={server} runbook onShell={onShell} />}
      {scan.refused && <Problem title={t('servers.scan.refused')} error={scan.refused} />}
      {scan.unread && !gone && <Problem title={t('servers.scan.unread')} error={scan.unread} onRetry={scan.readAgain} />}
      {scan.scan && (tab === 'results' || scan.busy) && <ServerScanResult server={server} scan={scan.scan} open={scan.mine} onAgain={() => void scan.start()} />}
      {tab === 'results' && !gone && <ServerResults key={advisory} server={server} advisory={advisory} onShell={onShell} />}
      {tab === 'history' && <ServerHistoryList server={server} />}
      {tab === 'collected' && <CollectedValues server={server} />}
      {tab === 'settings' && registered && <ServerSettings server={registered} />}
    </div>
  )
}
