import { useTranslation } from 'react-i18next'
import type { ServerStanding } from '../api/client'
import { SERVER_STATES, serverState } from './serverState'

/** How many servers stand how, as one bar whose parts lead to the list of those servers. */
export function ServerBar({ servers }: { servers: ServerStanding[] }) {
  const { t } = useTranslation()
  const states = servers.map(serverState)
  const unsure = servers.filter((server) => serverState(server) === 'none' && server.unknowns > 0).length
  const parts = SERVER_STATES.map((state) => ({ state, count: states.filter((each) => each === state).length }))
  return (
    <>
      <div className="server-bar" aria-hidden="true">
        {parts
          .filter(({ count }) => count > 0)
          .map(({ state, count }) => (
            <span key={state} className={`server-bar-${state}`} style={{ flexGrow: count }} />
          ))}
      </div>
      <ul className="server-bar-key">
        {parts.map(({ state, count }) => (
          <li key={state}>
            <a href={`#/servers?state=${state}`}>
              <span className={`server-bar-mark server-bar-${state}`} aria-hidden="true" />
              {t(`servers.state.${state}`)} <strong>{t('overview.count', { count })}</strong>
            </a>
          </li>
        ))}
      </ul>
      {unsure > 0 && <p className="page-note">{t('overview.unsure', { count: unsure })}</p>}
    </>
  )
}
