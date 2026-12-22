import { useQuery } from '@tanstack/react-query'
import { type ReactNode, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { Overview, ScanActivity } from '../api/client'
import { formatTime } from '../chat/resultText'
import { type Level, levelOf } from '../common/level'
import { LevelChips } from '../common/LevelChips'
import { Pager } from '../common/Pager'
import { Problem } from '../common/Problem'
import { SearchBox } from '../common/SearchBox'
import { usePaged } from '../common/usePaged'
import i18n from '../i18n/i18n'
import { overviewQuery } from './overviewQuery'
import { packageName } from './packageName'
import { PackageRow } from './PackageRow'
import { ServerBar } from './ServerBar'
import { serverState } from './serverState'

const PAGE = 5

interface Props {
  /** The package someone looked for. */
  find?: string
  waiting: { users: number; checks: number; classifications: number }
  activity: ScanActivity | null
  /** Where a question can be asked. */
  children?: ReactNode
}

/**
 * The first page of an administrator: what to fix first over all servers, how the servers stand
 * and what waits for a decision (WEB-01). Code counted and ordered it from stored results,
 * without a model (AGT-03).
 */
export function OverviewPage({ find = '', waiting, activity, children }: Props) {
  const { t } = useTranslation()
  const overview = useQuery(overviewQuery)
  const last = activity?.last_ended_at ? t('overview.lastScan', { time: formatTime(activity.last_ended_at, i18n.language) }) : ''
  const decisions = [
    { key: 'classifications', count: waiting.classifications, href: '#/classifications' },
    { key: 'checks', count: waiting.checks, href: '#/checks' },
    { key: 'users', count: waiting.users, href: '#/users' },
  ] as const
  const open = decisions.filter(({ count }) => count > 0)
  return (
    <div className="page">
      <div className="page-head">
        <h1>{overview.data ? heading(overview.data) : t('overview.title')}</h1>
        {overview.data && <p className="page-lead">{[lead(overview.data), last].filter(Boolean).join(' ')}</p>}
      </div>
      {overview.isPending && <p className="page-note">{t('overview.loading')}</p>}
      {overview.isError && (
        <Problem title={t('overview.failed')} error={overview.error} onRetry={() => overview.refetch()} retrying={overview.isFetching} />
      )}
      {overview.data && overview.data.servers.length === 0 && (
        <a className="button button-primary" href="#/servers">
          {t('servers.add')}
        </a>
      )}
      {overview.data && overview.data.packages.length > 0 && <ToFix key={find} overview={overview.data} find={find} />}
      <div className="overview-columns">
        {overview.data && overview.data.servers.length > 0 && (
          <section aria-labelledby="overview-servers">
            <h2 id="overview-servers">{t('overview.servers', { count: overview.data.servers.length })}</h2>
            <ServerBar servers={overview.data.servers} />
          </section>
        )}
        {open.length > 0 && (
          <section aria-labelledby="overview-waiting">
            <h2 id="overview-waiting">{t('overview.waiting.title')}</h2>
            <ul className="waiting-list">
              {open.map(({ key, count, href }) => (
                <li key={key}>
                  <div>
                    <strong>{t(`overview.waiting.${key}`, { count })}</strong>
                    <p className="page-note">{t(`overview.waiting.${key}Lead`)}</p>
                  </div>
                  <a className="button" href={href} aria-label={t('overview.waiting.review', { what: t(`overview.waiting.${key}`, { count }) })}>
                    {t('overview.waiting.open')}
                  </a>
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
      {children && <div className="overview-ask">{children}</div>}
    </div>
  )
}

function ToFix({ overview, find }: { overview: Overview; find: string }) {
  const { t } = useTranslation()
  const [asked, setAsked] = useState(find)
  const [level, setLevel] = useState<Level | 'all'>('all')
  const words = asked.trim().toLowerCase()
  const named = overview.packages.filter((each) => packageName(each).toLowerCase().includes(words))
  const found = level === 'all' ? named : named.filter((each) => levelOf(each) === level)
  const { shown, pager } = usePaged(found, PAGE, `${level} ${words}`)
  return (
    <section aria-labelledby="overview-fix">
      <h2 id="overview-fix">{t('overview.first')}</h2>
      {(overview.packages.length > PAGE || asked) && (
        <div className="list-tools">
          <SearchBox label={t('overview.search')} value={asked} onChange={setAsked} />
          <LevelChips items={named} value={level} onChange={setLevel} />
        </div>
      )}
      {shown.length === 0 && <p className="page-note">{t('list.noMatch')}</p>}
      <ul className="fix-list">
        {shown.map((each) => (
          <PackageRow key={`${each.package} ${each.family} ${each.malicious}`} standing={each} />
        ))}
      </ul>
      <Pager {...pager} />
    </section>
  )
}

function heading({ servers, packages }: Overview): string {
  if (servers.length === 0) return i18n.t('overview.noServers')
  const first = packages[0]
  if (!first) return i18n.t(servers.some((each) => serverState(each) === 'unknown') ? 'overview.notAllKnown' : 'overview.nothing')
  if (first.malicious) return i18n.t('overview.startRemoving', { name: packageName(first) })
  return first.fixable ? i18n.t('overview.startWith', { name: packageName(first) }) : i18n.t('overview.noneFixable')
}

function lead({ servers, packages }: Overview): string {
  if (servers.length === 0) return i18n.t('overview.noServersLead')
  const first = packages[0]
  if (first) return i18n.t(first.exploited ? 'overview.leadExploited' : 'overview.lead', { count: first.servers })
  return i18n.t('overview.nothingLead')
}
