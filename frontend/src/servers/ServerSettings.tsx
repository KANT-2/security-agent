import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { deleteJson, postJson, type RootDecision, type RootGrantSummary, type ServerSummary } from '../api/client'
import { askConfirm } from '../common/askConfirm'
import { asError } from '../common/asError'
import { Problem } from '../common/Problem'
import { AuthorizedKey } from './AuthorizedKey'
import { ConnectionTestPanel } from './ConnectionTestPanel'
import { type RootUse, SudoRules } from './SudoRules'
import { WorkAccount } from './WorkAccount'

const PATHS = { sshd: 'sshd-logins', settings: 'sshd-settings', containers: 'containers', libraries: 'libraries' }

/**
 * How the agent gets into a server and what it may read there: its key, the sudo rules and the
 * decisions on them, the work account, and taking the server off the list. None of it goes
 * through the model (SRV-01, SRV-05, REM-01).
 */
export function ServerSettings({ server }: { server: ServerSummary }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const [removing, setRemoving] = useState(false)
  const [error, setError] = useState<Error | null>(null)
  const path = `/api/servers/${encodeURIComponent(server.name)}`

  async function decideRoot(use: RootUse, decision: RootDecision) {
    // The administrator's decision is saved through the server API, never by the model (SEC-06).
    await postJson<RootGrantSummary>(`${path}/${PATHS[use]}`, { decision })
    await client.invalidateQueries({ queryKey: ['servers'] })
  }

  async function remove() {
    if (!(await askConfirm(t('servers.confirmDelete', { name: server.name }), t('confirm.delete')))) return
    setRemoving(true)
    setError(null)
    try {
      await deleteJson(path)
    } catch (e) {
      setError(asError(e))
      setRemoving(false)
      return
    }
    window.location.hash = '#/servers'
    await Promise.all(['servers', 'overview'].map((key) => client.invalidateQueries({ queryKey: [key] })))
  }

  return (
    <>
      <section aria-labelledby="server-access">
        <h2 id="server-access">{t('servers.settings.access')}</h2>
        <p className="server-access-line">
          <code>
            {server.user}@{server.address}:{server.port}
          </code>
        </p>
        <ConnectionTestPanel server={server.name} />
        {server.authorized_key && <AuthorizedKey user={server.user} line={server.authorized_key} />}
      </section>
      <section aria-labelledby="server-root">
        <h2 id="server-root">{t('servers.settings.root')}</h2>
        <SudoRules
          server={server.name}
          logins={server.sshd_logins ?? null}
          settings={server.sshd_settings ?? null}
          containers={server.containers ?? null}
          libraries={server.libraries ?? null}
          onDecide={decideRoot}
        />
      </section>
      <section aria-labelledby="server-work">
        <h2 id="server-work">{t('servers.settings.work')}</h2>
        <WorkAccount server={server.name} />
      </section>
      <section aria-labelledby="server-remove">
        <h2 id="server-remove">{t('servers.settings.remove')}</h2>
        <p className="page-note">{t('servers.settings.removeLead')}</p>
        <button type="button" className="button" disabled={removing} onClick={() => void remove()}>
          {t('servers.delete', { name: server.name })}
        </button>
        {error && <Problem title={t('servers.deleteFailed')} error={error} />}
      </section>
    </>
  )
}
