import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getJson, type ServerStanding, type ServerSummary } from '../api/client'
import { formatTime } from '../chat/resultText'
import { serverLink } from '../chat/useRoute'
import { Chips } from '../common/Chips'
import { Pager } from '../common/Pager'
import { Problem } from '../common/Problem'
import { SearchBox } from '../common/SearchBox'
import { SeverityBadge } from '../common/SeverityBadge'
import { usePaged } from '../common/usePaged'
import { overviewQuery } from '../overview/overviewQuery'
import { SERVER_STATES, type ServerState, serverState } from '../overview/serverState'
import { AuthorizedKey } from './AuthorizedKey'
import { RegisterServer } from './RegisterServer'

/** How many servers a page of the list has. */
export const SERVER_PAGE = 20

/**
 * The registered servers, the only ones the agent connects to (SRV-01, SEC-02): where each stands,
 * leading to its own page. The administrator registers a server here after comparing its host key.
 */
export function ServersPage({ state = null }: { state?: ServerState | null }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const servers = useQuery({ queryKey: ['servers'], queryFn: () => getJson<ServerSummary[]>('/api/servers') })
  const overview = useQuery(overviewQuery)
  const [asked, setAsked] = useState('')
  const [picked, setPicked] = useState<ServerState | 'all'>(state ?? 'all')
  const [adding, setAdding] = useState(false)
  const [fresh, setFresh] = useState<string | null>(null)

  const standings = new Map(overview.data?.servers.map((each) => [each.name, each]))
  const all = servers.data ?? []
  const words = asked.trim().toLowerCase()
  const named = all.filter((server) => server.name.toLowerCase().includes(words))
  // A server registered since the counting was never judged.
  const stateOf = (name: string): ServerState => {
    const standing = standings.get(name)
    return standing ? serverState(standing) : 'unknown'
  }
  const known = overview.isSuccess
  const found = picked === 'all' || !known ? named : named.filter((server) => stateOf(server.name) === picked)
  const { shown, pager } = usePaged(found, SERVER_PAGE, `${picked} ${words}`)
  const added = fresh ? all.find((server) => server.name === fresh) : undefined
  const empty = servers.isSuccess && all.length === 0

  async function registered(name: string) {
    // No test yet: the agent's key cannot log in until the administrator authorizes it (#115).
    setFresh(name)
    setAdding(true)
    await Promise.all(['servers', 'overview'].map((key) => client.invalidateQueries({ queryKey: [key] })))
  }

  return (
    <div className="page">
      <div className="page-head">
        <div className="section-head">
          <h1>{t('servers.title')}</h1>
          {!empty && servers.isSuccess && (
            <button type="button" className="button button-primary" aria-expanded={adding} onClick={() => setAdding(!adding)}>
              {!adding && <Plus size={16} aria-hidden="true" />}
              {t(adding ? 'servers.closeForm' : 'servers.add')}
            </button>
          )}
        </div>
        {empty && <p className="page-lead">{t('servers.empty')}</p>}
      </div>
      {added && (
        <section className="page-card" aria-labelledby="fresh-server">
          <h2 id="fresh-server">{t('servers.fresh', { name: added.name })}</h2>
          {added.authorized_key && <AuthorizedKey user={added.user} line={added.authorized_key} />}
          <a className="button" href={serverLink(added.name, 'settings')}>
            {t('servers.toSettings')}
          </a>
        </section>
      )}
      {(adding || empty) && <RegisterServer onRegistered={registered} />}
      {servers.isPending && <p className="page-note">{t('servers.loading')}</p>}
      {servers.isError && (
        <Problem title={t('servers.failed')} error={servers.error} onRetry={() => servers.refetch()} retrying={servers.isFetching} />
      )}
      {all.length > 0 && (
        <section aria-label={t('servers.registered')}>
          <div className="list-tools">
            <SearchBox label={t('servers.search')} value={asked} onChange={setAsked} />
            {known && (
              <Chips
                label={t('servers.stateLabel')}
                value={picked}
                onChange={setPicked}
                options={[
                  { key: 'all', label: t('list.all'), count: named.length },
                  ...SERVER_STATES.map((key) => ({
                    key,
                    label: t(`servers.state.${key}`),
                    count: named.filter((server) => stateOf(server.name) === key).length,
                  })),
                ]}
              />
            )}
          </div>
          {overview.isError && (
            <Problem title={t('servers.standingsFailed')} error={overview.error} onRetry={() => overview.refetch()} retrying={overview.isFetching} />
          )}
          {shown.length === 0 ? (
            <p className="page-note">{t('list.noMatch')}</p>
          ) : (
            <table className="data-table server-table">
              <thead>
                <tr>
                  <th scope="col">{t('servers.column.name')}</th>
                  <th scope="col">{t('servers.column.toFix')}</th>
                  <th scope="col">{t('servers.column.unknowns')}</th>
                  <th scope="col">{t('servers.column.last')}</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((server) => (
                  <Row key={server.name} name={server.name} standing={standings.get(server.name)} counting={overview.isPending} />
                ))}
              </tbody>
            </table>
          )}
          <Pager {...pager} />
        </section>
      )}
    </div>
  )
}

function Row({ name, standing, counting }: { name: string; standing?: ServerStanding; counting: boolean }) {
  const { t, i18n } = useTranslation()
  const judged = standing?.judged_at
  return (
    <tr>
      <th scope="row">
        <a href={serverLink(name)}>{name}</a>
      </th>
      <td data-label={t('servers.column.toFix')}>
        {judged && standing.to_fix > 0 && (
          <>
            <SeverityBadge severity={standing.severity} malicious={standing.malicious} /> {t('list.count', { n: standing.to_fix })}
          </>
        )}
        {judged && standing.to_fix === 0 && t('list.none')}
        {!judged && (counting ? '…' : t('servers.notJudged'))}
      </td>
      <td data-label={t('servers.column.unknowns')}>
        {standing?.unreachable ? t('servers.unreachable') : judged ? (standing.unknowns ? t('list.count', { n: standing.unknowns }) : t('list.none')) : '-'}
      </td>
      <td data-label={t('servers.column.last')}>{judged ? formatTime(judged, i18n.language) : '-'}</td>
    </tr>
  )
}
