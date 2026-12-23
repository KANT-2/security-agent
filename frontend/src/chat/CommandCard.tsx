import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Ban, CircleAlert, CircleCheck, CircleHelp, Clock, Terminal } from 'lucide-react'
import { useCallback, useEffect, useRef, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { getJson, postJson, type WorkAccountSummary, type WorkCommandSummary } from '../api/client'
import type { CommandRequest } from '../api/events'
import { CommandOutput } from './CommandOutput'
import { workAccountQuery } from '../servers/workAccountQuery'
import { Problem } from '../common/Problem'
import { asError } from '../common/asError'

interface Props {
  request: CommandRequest
  /** Whether the conversation went on: nothing is decided here any more. */
  settled: boolean
  canDecide?: boolean
  /** Called when the administrator is done with the command, and the conversation can go on. */
  onSettled?: () => void
  /** Whether no conversation waits for it, as with a runbook's command: its output is only shown. */
  alone?: boolean
}

/**
 * A command the model proposed, or one of a runbook, for the administrator to run or deny (REM-01).
 *
 * The server, the account and the command are read from the server's record, whose text is what
 * runs: nothing of them comes from the conversation. The command is shown whole. Running it is
 * an administrator's request to the server, never the answer the conversation goes on with (SEC-06).
 * A command that ran waits for them to send its output, or to go on without it.
 */
export function CommandCard({ request, settled, canDecide = true, onSettled, alone = false }: Props) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const key = ['work-command', request.command]
  const path = `/api/commands/${request.command}`
  const found = useQuery({
    queryKey: key,
    queryFn: () => getJson<WorkCommandSummary>(path),
    enabled: canDecide,
    refetchInterval: ({ state }) =>
      state.data?.state === 'running' ? 1000 : state.data?.state === 'waiting' && !settled ? 30_000 : false,
  })
  const account = useQuery({ ...workAccountQuery(request.server), enabled: canDecide && !settled })
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<Error | null>(null)
  const command = found.data

  // Going on by itself is for a command decided on here: opening an old conversation starts nothing.
  const decided = useRef(false)
  const over = !!command && command.state !== 'waiting' && command.state !== 'running'
  const ran = command?.state === 'running' || command?.state === 'finished' || command?.state === 'unknown'
  const goOnIfDecided = useCallback(() => {
    if (!decided.current) return
    decided.current = false
    onSettled?.()
  }, [onSettled])
  useEffect(() => {
    if (over && !ran && !settled) goOnIfDecided()
  }, [over, ran, settled, goOnIfDecided])

  async function decide(action: 'run' | 'deny') {
    setSaving(true)
    setError(null)
    try {
      const next = await postJson<WorkCommandSummary>(`${path}/${action}`)
      decided.current = true
      client.setQueryData(key, next)
    } catch (e) {
      setError(asError(e))
      // It may be over, or the key locked again: show what holds now.
      void client.invalidateQueries({ queryKey: key })
      void client.invalidateQueries({ queryKey: workAccountQuery(request.server).queryKey })
    } finally {
      setSaving(false)
    }
  }

  const locked = !(account.data as WorkAccountSummary | undefined)?.unlocked
  return (
    <article className={over || settled ? 'ask ask-settled' : 'ask'} aria-label={t('command.label', { server: request.server })}>
      <header className="ask-head">
        <span className="ask-icon" aria-hidden="true">
          <Terminal size={18} />
        </span>
        <div className="ask-title">
          <h3>
            <Trans i18nKey={ran ? 'command.titleRan' : 'command.title'} components={{ server: <code>{command?.server ?? request.server}</code> }} />
          </h3>
          {command && (
            <p>
              <Trans i18nKey="command.account" components={{ account: <code>{command.account}</code> }} />
            </p>
          )}
        </div>
      </header>
      {found.isError && (
        <Problem title={t('command.failed')} error={found.error} onRetry={() => found.refetch()} retrying={found.isFetching} />
      )}
      {command && (
        <div className="command-body">
          {/* As it is, never cut or folded: what is approved is what runs. */}
          <pre className="command-text" dir="ltr" tabIndex={0} aria-label={t('command.text')}>
            {command.command}
          </pre>
          {command.unusual.length > 0 && (
            <p className="command-warning">
              <CircleAlert size={16} aria-hidden="true" />
              <span>
                {t('command.unusual')} <code>{command.unusual.join(', ')}</code>
              </span>
            </p>
          )}
          {command.long_gap && (
            <p className="command-warning">
              <CircleAlert size={16} aria-hidden="true" />
              {t('command.longGap')}
            </p>
          )}
          <p className="command-reason">
            <strong>{command.from_runbook ? t('command.fromRunbook') : t('command.reason')}</strong> {command.reason}
          </p>
        </div>
      )}
      <div className="ask-actions">
        {!canDecide ? (
          <Outcome icon={<Clock size={16} aria-hidden="true" />} kind="waiting" text={t('command.adminDecides')} />
        ) : command?.state === 'waiting' && !settled ? (
          <>
            <button
              type="button"
              className="button button-primary"
              disabled={saving || locked}
              onClick={() => void decide('run')}
            >
              {saving ? t('command.starting') : t('command.run')}
            </button>
            <button type="button" className="button button-quiet" disabled={saving} onClick={() => void decide('deny')}>
              {t('command.deny')}
            </button>
            <p className="ask-needed">{account.isSuccess && locked ? t('command.locked') : t('command.once')}</p>
          </>
        ) : (
          command && <State command={command} />
        )}
        {error && (
          <Problem title={t('command.saveFailed')} error={error} />
        )}
      </div>
      {ran && (
        <CommandOutput
          command={command.id}
          account={command.account}
          running={command.state === 'running'}
          settled={settled}
          alone={alone}
          onDone={() => onSettled?.()}
          onNothing={goOnIfDecided}
        />
      )}
    </article>
  )
}

function State({ command }: { command: WorkCommandSummary }) {
  const { t } = useTranslation()
  switch (command.state) {
    case 'waiting':
      return <Outcome icon={<Clock size={16} aria-hidden="true" />} kind="waiting" text={t('command.state.skipped')} />
    case 'running':
      return (
        <Outcome
          icon={<Clock size={16} aria-hidden="true" />}
          kind="waiting"
          text={command.overdue ? t('command.state.overdue') : t('command.state.running')}
        />
      )
    case 'finished':
      return command.exit_code === 0 ? (
        <Outcome icon={<CircleCheck size={16} aria-hidden="true" />} kind="applied" text={t('command.state.succeeded')} />
      ) : (
        <Outcome
          icon={<CircleAlert size={16} aria-hidden="true" />}
          kind="failed"
          text={t('command.state.failed', { code: command.exit_code })}
        />
      )
    case 'unknown':
      return <Outcome icon={<CircleHelp size={16} aria-hidden="true" />} kind="waiting" text={t('command.state.unknown')} />
    case 'denied':
      return <Outcome icon={<Ban size={16} aria-hidden="true" />} kind="dismissed" text={t('command.state.denied')} />
    case 'expired':
      return <Outcome icon={<Ban size={16} aria-hidden="true" />} kind="dismissed" text={t('command.state.expired')} />
  }
}

function Outcome({ icon, kind, text }: { icon: React.ReactNode; kind: string; text: string }) {
  return (
    <p role="status" className={`ask-outcome ask-outcome-${kind}`}>
      {icon}
      {text}
    </p>
  )
}
