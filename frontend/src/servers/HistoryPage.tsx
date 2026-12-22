import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { ArrowLeft } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { getJson, type HistoryScan, type HistorySuppression, type ServerHistory, type StoredResults } from '../api/client'
import { Fold } from '../chat/Fold'
import { ReportView } from '../chat/ReportView'
import { formatTime } from '../chat/resultText'
import { HistoryScanItem } from './HistoryScanItem'
import { historyEntries } from './historyEntries'
import { Problem } from '../common/Problem'

/**
 * What the scans of one server found over time, for administrators (#209). Code made all of it from
 * what scans stored (AGT-03). Names come from servers and outside data: text only (SEC-06).
 */
export function HistoryPage({ server }: { server: string }) {
  const { t, i18n } = useTranslation()
  const base = `/api/servers/${encodeURIComponent(server)}`
  const stored = useQuery({ queryKey: ['server-results', server], queryFn: () => getJson<StoredResults>(`${base}/results`) })
  const history = useInfiniteQuery({
    queryKey: ['server-history', server],
    queryFn: ({ pageParam }) =>
      getJson<ServerHistory>(`${base}/history${pageParam ? `?before=${encodeURIComponent(pageParam)}` : ''}`),
    initialPageParam: '',
    getNextPageParam: (last) => last.before ?? undefined,
  })
  const entries = historyEntries(history.data?.pages ?? [])
  return (
    <div className="page">
      <div className="page-head">
        <a className="page-back" href="#/servers">
          <ArrowLeft size={15} aria-hidden="true" />
          {t('servers.title')}
        </a>
        <div className="section-head">
          <h1>{t('history.title', { server })}</h1>
          <div className="server-actions">
            <a className="button" href={`#/collected/${server}`}>
              {t('collected.open')}
            </a>
            <a className="button" href={`#/fix/${server}`}>
              {t('servers.fix')}
            </a>
          </div>
        </div>
        <p className="page-lead">{t('history.lead')}</p>
      </div>
      <section aria-labelledby="history-now">
        <h2 id="history-now">{t('history.now')}</h2>
        {stored.isPending && <p className="page-note">{t('history.loading')}</p>}
        {stored.isError && (
          <Problem title={t('history.nowFailed')} error={stored.error} onRetry={() => stored.refetch()} retrying={stored.isFetching} />
        )}
        {stored.isSuccess && !stored.data.report && <p className="page-note">{t('history.neverJudged')}</p>}
        {stored.data?.report && stored.data.judged_at && (
          <>
            <p className="page-note">{t('history.judged', { time: formatTime(stored.data.judged_at, i18n.language) })}</p>
            <ReportView report={stored.data.report} fixes />
          </>
        )}
      </section>
      <section aria-labelledby="history-past">
        <h2 id="history-past">{t('history.past')}</h2>
        {history.isPending && <p className="page-note">{t('history.loading')}</p>}
        {history.isSuccess && entries.length === 0 && <p className="page-note">{t('history.empty')}</p>}
        <ol className="history-list">
          {entries.map((entry) =>
            entry.kind === 'scan' ? (
              <HistoryScanItem key={entry.at} server={server} scan={entry.scan} />
            ) : entry.kind === 'suppression' ? (
              <SuppressionEvent key={`${entry.at} ${entry.event.event} ${entry.event.target}`} event={entry.event} />
            ) : (
              <QuietScans key={entry.at} server={server} scans={entry.scans} />
            ),
          )}
        </ol>
        {history.isError && (
          <Problem title={t('history.failed')} error={history.error} onRetry={() => history.refetch()} retrying={history.isFetching} />
        )}
        {history.hasNextPage && (
          <button
            type="button"
            className="button"
            disabled={history.isFetchingNextPage}
            onClick={() => void history.fetchNextPage()}
          >
            {history.isFetchingNextPage ? t('history.loading') : t('history.older')}
          </button>
        )}
      </section>
    </div>
  )
}

/** Scheduled scans in a row that changed nothing, in one line that opens. */
function QuietScans({ server, scans }: { server: string; scans: HistoryScan[] }) {
  const { t, i18n } = useTranslation()
  return (
    <li className="history-quiet">
      <Fold
        label={t('history.quiet', {
          n: scans.length,
          from: formatTime(scans[scans.length - 1].at, i18n.language),
          to: formatTime(scans[0].at, i18n.language),
        })}
      >
        {() => (
          <ol className="history-list">
            {scans.map((scan) => (
              <HistoryScanItem key={scan.at} server={server} scan={scan} />
            ))}
          </ol>
        )}
      </Fold>
    </li>
  )
}

function SuppressionEvent({ event }: { event: HistorySuppression }) {
  const { t, i18n } = useTranslation()
  return (
    <li className="history-item">
      <p className="history-head">
        <time dateTime={event.at}>{formatTime(event.at, i18n.language)}</time>
        <strong>{t(`history.${event.severity ? 'lowering' : 'suppression'}.${event.event}`)}</strong>
        <code>{event.target}</code>
        {event.login && <span>{event.login}</span>}
      </p>
      {event.event === 'made' && (
        <p className="history-note">
          {event.severity && <>{t('history.lowering.to', { severity: t(`severity.${event.severity}`) })} </>}
          {t('history.suppression.until', { until: formatTime(event.until, i18n.language) })}{' '}
          {t('result.suppressedReason', { reason: event.reason })}
        </p>
      )}
    </li>
  )
}
