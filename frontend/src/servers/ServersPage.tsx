import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  type ConnectionTest,
  deleteJson,
  getJson,
  postJson,
  type RootDecision,
  type RootGrantSummary,
  type ServerSummary,
} from '../api/client'
import { RegisterServer } from './RegisterServer'
import type { RootUse } from './SudoRules'
import { ServerRow, type TestState } from './ServerRow'
import { Problem } from '../common/Problem'
import { askConfirm } from '../common/askConfirm'
import { asError } from '../common/asError'

/**
 * The registered servers: the only ones the agent connects to (SRV-01, SEC-02). The administrator
 * registers a server after comparing its host key, authorizes the key the agent made for it, tests
 * the connection, gets the sudo rules for reading as root, decides what is read so, and removes it here. None of
 * it goes through the model.
 */
export function ServersPage() {
  const { t } = useTranslation()
  const client = useQueryClient()
  const servers = useQuery({ queryKey: ['servers'], queryFn: () => getJson<ServerSummary[]>('/api/servers') })
  const [tests, setTests] = useState<Record<string, TestState>>({})
  const [fresh, setFresh] = useState<string | null>(null)

  async function test(name: string) {
    setTests((current) => ({ ...current, [name]: { state: 'running' } }))
    let next: TestState
    try {
      const result = await postJson<ConnectionTest>(`/api/servers/${encodeURIComponent(name)}/test`)
      next = { state: 'done', result }
    } catch (e) {
      next = { state: 'failed', title: t('servers.result.failed'), error: asError(e) }
    }
    setTests((current) => ({ ...current, [name]: next }))
  }

  async function remove(name: string) {
    if (!(await askConfirm(t('servers.confirmDelete', { name }), t('confirm.delete')))) return
    try {
      await deleteJson(`/api/servers/${encodeURIComponent(name)}`)
    } catch (e) {
      setTests((current) => ({ ...current, [name]: { state: 'failed', title: t('servers.deleteFailed'), error: asError(e) } }))
      return
    }
    setTests((current) => {
      const next = { ...current }
      delete next[name]
      return next
    })
    await client.invalidateQueries({ queryKey: ['servers'] })
  }

  async function decideRoot(name: string, use: RootUse, decision: RootDecision) {
    // The administrator's decision is saved through the server API, never by the model (SEC-06).
    const path = { sshd: 'sshd-logins', settings: 'sshd-settings', containers: 'containers', libraries: 'libraries' }[use]
    await postJson<RootGrantSummary>(`/api/servers/${encodeURIComponent(name)}/${path}`, { decision })
    await client.invalidateQueries({ queryKey: ['servers'] })
  }

  async function registered(name: string) {
    // No test yet: the agent's key cannot log in until the administrator authorizes it (#115).
    setFresh(name)
    await client.invalidateQueries({ queryKey: ['servers'] })
  }

  function toForm() {
    const name = document.getElementById('server-name')
    name?.closest('.register')?.scrollIntoView?.({ block: 'start' })
    name?.focus({ preventScroll: true })
  }

  return (
    <div className="page">
      <div className="page-head">
        <h1>{t('servers.title')}</h1>
        <p className="page-lead">{t('servers.lead')}</p>
      </div>
      <section aria-labelledby="registered-servers">
        <div className="section-head">
          <h2 id="registered-servers">{t('servers.registered')}</h2>
          {/* The form is below the list, out of sight once there are a few servers. */}
          {servers.isSuccess && servers.data.length > 0 && (
            <button type="button" className="button" onClick={toForm}>
              <Plus size={16} aria-hidden="true" />
              {t('servers.add')}
            </button>
          )}
        </div>
        {servers.isPending && <p className="page-note">{t('servers.loading')}</p>}
        {servers.isError && (
          <Problem title={t('servers.failed')} error={servers.error} onRetry={() => servers.refetch()} retrying={servers.isFetching} />
        )}
        {servers.isSuccess && servers.data.length === 0 && <p className="page-note">{t('servers.empty')}</p>}
        {servers.isSuccess && servers.data.length > 0 && (
          <ul className="server-list">
            {servers.data.map((server) => (
              <ServerRow
                key={server.name}
                server={server}
                test={tests[server.name]}
                fresh={server.name === fresh}
                onTest={() => void test(server.name)}
                onDelete={() => void remove(server.name)}
                onDecideRoot={(use, decision) => decideRoot(server.name, use, decision)}
              />
            ))}
          </ul>
        )}
      </section>
      <RegisterServer onRegistered={registered} />
    </div>
  )
}
