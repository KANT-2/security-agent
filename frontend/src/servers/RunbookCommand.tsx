import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getJson, postJson, type RunbookCommandView, type WorkCommandSummary } from '../api/client'
import { CommandCard } from '../chat/CommandCard'
import { CopyText } from './CopyText'
import { Problem } from '../common/Problem'
import { asError } from '../common/asError'

interface Props {
  server: string
  advisory: string
  command: RunbookCommandView
}

/**
 * One command of a runbook. Preparing it runs nothing: it puts the command up for the same
 * approval as one a model proposed, where the administrator runs or denies it (REM-01).
 */
export function RunbookCommand({ server, advisory, command }: Props) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const [prepared, setPrepared] = useState(command.latest?.id ?? null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<Error | null>(null)
  // What the card below reads, followed here to know when the command can be prepared again.
  const found = useQuery({
    queryKey: ['work-command', prepared],
    queryFn: () => getJson<WorkCommandSummary>(`/api/commands/${prepared}`),
    enabled: prepared !== null,
  })
  const going = prepared !== null && (!found.data || found.data.state === 'waiting' || found.data.state === 'running')

  async function prepare() {
    setSaving(true)
    setError(null)
    try {
      const path = `/api/servers/${encodeURIComponent(server)}/runbook/commands`
      const body = { advisory_id: advisory, position: command.position, text: command.text }
      const next = await postJson<WorkCommandSummary>(path, body)
      client.setQueryData(['work-command', next.id], next)
      setPrepared(next.id)
    } catch (e) {
      setError(asError(e))
      // The runbook may have changed: show it as it is now.
      void client.invalidateQueries({ queryKey: ['runbook', server, advisory] })
    } finally {
      setSaving(false)
    }
  }

  return (
    <>
      {prepared === null ? (
        <div className="runbook-text">
          <pre className="command-text" dir="ltr" tabIndex={0} aria-label={t('command.text')}>
            {command.text}
          </pre>
          <CopyText text={command.text} label={t('servers.key.copyCommand')} />
        </div>
      ) : (
        <CommandCard
          key={prepared}
          request={{ id: String(prepared), type: 'command', command: prepared, server }}
          settled={false}
          alone
        />
      )}
      {command.held ? (
        <p className="page-note">{t(`runbook.held.${command.held}`)}</p>
      ) : (
        !going && (
          <button type="button" className="button" disabled={saving} onClick={() => void prepare()}>
            {prepared === null ? t('runbook.prepare') : t('runbook.again')}
          </button>
        )
      )}
      {error && (
        <Problem title={t('command.saveFailed')} error={error} />
      )}
    </>
  )
}
