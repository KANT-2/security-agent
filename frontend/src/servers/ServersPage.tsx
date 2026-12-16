import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type ConnectionTest, deleteJson, getJson, postJson, type ServerSummary } from '../api/client'
import { RegisterServer } from './RegisterServer'
import { ServerRow, type TestState } from './ServerRow'

/**
 * The registered servers: the only ones the agent connects to (SRV-01, SEC-02). The administrator
 * registers a server after comparing its host key, tests the connection and removes it here.
 * None of it goes through the model.
 */
export function ServersPage() {
  const { t } = useTranslation()
  const client = useQueryClient()
  const servers = useQuery({ queryKey: ['servers'], queryFn: () => getJson<ServerSummary[]>('/api/servers') })
  const [tests, setTests] = useState<Record<string, TestState>>({})

  async function test(name: string) {
    setTests((current) => ({ ...current, [name]: { state: 'running' } }))
    let next: TestState
    try {
      const result = await postJson<ConnectionTest>(`/api/servers/${encodeURIComponent(name)}/test`)
      next = { state: 'done', result }
    } catch (e) {
      next = { state: 'failed', message: t('servers.result.failed', { reason: e instanceof Error ? e.message : String(e) }) }
    }
    setTests((current) => ({ ...current, [name]: next }))
  }

  async function remove(name: string) {
    if (!window.confirm(t('servers.confirmDelete', { name }))) return
    try {
      await deleteJson(`/api/servers/${encodeURIComponent(name)}`)
    } catch (e) {
      const error = e instanceof Error ? e.message : String(e)
      setTests((current) => ({ ...current, [name]: { state: 'failed', message: t('servers.deleteFailed', { reason: error }) } }))
      return
    }
    setTests((current) => {
      const next = { ...current }
      delete next[name]
      return next
    })
    await client.invalidateQueries({ queryKey: ['servers'] })
  }

  async function registered(name: string) {
    await client.invalidateQueries({ queryKey: ['servers'] })
    // The first test runs at once, so the administrator sees whether a scan could log in.
    await test(name)
  }

  return (
    <div className="page">
      <h1>{t('servers.title')}</h1>
      <p className="page-lead">{t('servers.lead')}</p>
      <section aria-labelledby="registered-servers">
        <h2 id="registered-servers">{t('servers.registered')}</h2>
        {servers.isPending && <p className="page-note">{t('servers.loading')}</p>}
        {servers.isError && (
          <p role="alert" className="page-error">
            {t('servers.failed', { reason: servers.error.message })}
          </p>
        )}
        {servers.isSuccess && servers.data.length === 0 && <p className="page-note">{t('servers.empty')}</p>}
        {servers.isSuccess && servers.data.length > 0 && (
          <ul className="server-list">
            {servers.data.map((server) => (
              <ServerRow
                key={server.name}
                server={server}
                test={tests[server.name]}
                onTest={() => void test(server.name)}
                onDelete={() => void remove(server.name)}
              />
            ))}
          </ul>
        )}
      </section>
      <RegisterServer onRegistered={registered} />
    </div>
  )
}
