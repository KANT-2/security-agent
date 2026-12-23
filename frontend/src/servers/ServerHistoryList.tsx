import { useInfiniteQuery } from '@tanstack/react-query'
import { History } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { getJson, type HistoryScan, type HistorySuppression, type ServerHistory } from '../api/client'
import { Fold } from '../chat/Fold'
import { formatTime } from '../chat/resultText'
import { HistoryScanItem } from './HistoryScanItem'
import { historyEntries } from './historyEntries'
import { Empty } from '../common/Empty'
import { Problem } from '../common/Problem'

/**
 * What the scans of one server found over time, for administrators (#209). Code made all of it from
 * what scans stored (AGT-03). Names come from servers and outside data: text only (SEC-06).
 */
export function ServerHistoryList({ server }: { server: string }) {
  const { t } = useTranslation()
  const base = `/api/servers/${encodeURIComponent(server)}`
  const history = useInfiniteQuery({
    queryKey: ['server-history', server],
    queryFn: ({ pageParam }) =>
      getJson<ServerHistory>(`${base}/history${pageParam ? `?before=${encodeURIComponent(pageParam)}` : ''}`),
    initialPageParam: '',
    getNextPageParam: (last) => last.before ?? undefined,
  })
  const entries = historyEntries(history.data?.pages ?? [])
  return (
    <section aria-labelledby="history-past">
      <h2 id="history-past">{t('history.past')}</h2>
      <p className="page-note">{t('history.lead')}</p>
      {history.isPending && <p className="page-note">{t('history.loading')}</p>}
      {history.isSuccess && entries.length === 0 && (
        <Empty icon={History} title={t('history.empty')}>
          {t('history.emptyNext')}
        </Empty>
      )}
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
