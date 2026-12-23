import { useQuery } from '@tanstack/react-query'
import { useEffect, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getJson, postEmpty, type WorkOutputText } from '../api/client'
import { Problem } from '../common/Problem'
import { asError } from '../common/asError'
import { SudoNotice } from './SudoNotice'

interface Props {
  command: number
  /** The work account it ran as. */
  account: string
  running: boolean
  /** Whether the conversation went on: nothing can be sent for this command any more. */
  settled: boolean
  /** Whether there is no conversation, so nothing is sent: the output is only shown. */
  alone?: boolean
  /** Go on with the conversation, after sending or without it. */
  onDone: () => void
  /** Called when the command ended without printing anything, so there is nothing to choose. */
  onNothing: () => void
}

/**
 * What an approved command printed, for the administrator to read first (REM-01, SEC-04).
 *
 * The model reads none of it until they press the button, and then only what is left in the box.
 * It goes through the administrators' API, never in the answer the conversation goes on with.
 * The text is a server's: it is only ever shown as text (SEC-06).
 */
export function CommandOutput({ command, account, running, settled, alone = false, onDone, onNothing }: Props) {
  const { t } = useTranslation()
  const id = useId()
  const path = `/api/commands/${command}`
  const [opened, setOpened] = useState(false)
  const output = useQuery({
    // Read again once it ended: what was read while it ran may miss the last lines.
    queryKey: ['work-output', command, running],
    queryFn: () => getJson<WorkOutputText>(`${path}/output`),
    enabled: !settled || opened,
    refetchInterval: running ? 2000 : false,
    // An hour after the end it is gone, and reading it again would only take the text away.
    refetchOnWindowFocus: false,
    retry: false,
  })
  const [edited, setEdited] = useState<string | null>(null)
  const [sending, setSending] = useState(false)
  const [error, setError] = useState<Error | null>(null)

  const printed = output.data
  const nothing = !!printed && !printed.text.trim()
  useEffect(() => {
    if (nothing && !running && !settled) onNothing()
  }, [nothing, running, settled, onNothing])

  const sudo = printed && <SudoNotice printed={printed.text} account={account} />

  if (settled) {
    return (
      <details className="command-output" onToggle={(event) => setOpened(event.currentTarget.open)}>
        <summary>{t('command.output.show')}</summary>
        {output.isError && <Problem title={t('command.output.unread')} error={output.error} onRetry={() => output.refetch()} retrying={output.isFetching} />}
        {printed && <Printed printed={printed} />}
        {sudo}
      </details>
    )
  }
  if (running) {
    return printed && !nothing ? (
      <div className="command-output">
        <Printed printed={printed} />
      </div>
    ) : null
  }
  if (output.isPending) return null
  if (alone) {
    return (
      <div className="command-output">
        {output.isError && <Problem title={t('command.output.unread')} error={output.error} onRetry={() => output.refetch()} retrying={output.isFetching} />}
        {printed && <Printed printed={printed} />}
        {sudo}
      </div>
    )
  }

  const text = edited ?? (printed ? ending(printed.text, printed.most_sent) : '')
  const tooLong = !!printed && text.length > printed.most_sent

  async function send() {
    setSending(true)
    setError(null)
    try {
      await postEmpty(`${path}/send`, { text })
      onDone()
    } catch (e) {
      setError(asError(e))
      setSending(false)
    }
  }

  return (
    <div className="command-output">
      {output.isError && <Problem title={t('command.output.unread')} error={output.error} onRetry={() => output.refetch()} retrying={output.isFetching} />}
      {nothing && <p>{t('command.output.nothing')}</p>}
      {printed && !nothing && (
        <>
          <label htmlFor={id}>{t('command.output.label')}</label>
          <p id={`${id}-hint`}>{t('command.output.hint')}</p>
          {printed.text.length > printed.most_sent && (
            <details>
              <summary>{t('command.output.whole', { most: printed.most_sent.toLocaleString() })}</summary>
              <Printed printed={printed} />
            </details>
          )}
          <textarea
            id={id}
            aria-describedby={`${id}-hint`}
            dir="ltr"
            spellCheck={false}
            value={text}
            disabled={sending}
            onChange={(event) => setEdited(event.target.value)}
          />
          {tooLong && <Problem title={t('command.output.tooLong', { most: printed.most_sent.toLocaleString() })} />}
        </>
      )}
      {sudo}
      <div className="command-output-actions">
        {printed && !nothing && (
          <button
            type="button"
            className="button button-primary"
            disabled={sending || tooLong || !text.trim()}
            onClick={() => void send()}
          >
            {sending ? t('command.output.sending') : t('command.output.send')}
          </button>
        )}
        <button type="button" className="button button-quiet" disabled={sending} onClick={onDone}>
          {t('command.output.skip')}
        </button>
      </div>
      {error && (
        <Problem title={t('command.output.failed')} error={error} />
      )}
    </div>
  )
}

function Printed({ printed }: { printed: WorkOutputText }) {
  const { t } = useTranslation()
  return (
    <>
      {printed.cut && <p>{t('command.output.cut')}</p>}
      <pre className="command-text command-printed" dir="ltr" tabIndex={0} aria-label={t('command.output.text')}>
        {printed.text || t('command.output.nothing')}
      </pre>
    </>
  )
}

/** The end of a long text, from the start of a line if it has one: errors come last. */
function ending(text: string, most: number) {
  if (text.length <= most) return text
  const tail = text.slice(-most)
  return tail.slice(tail.indexOf('\n') + 1).replace(/^[\udc00-\udfff]/, '')
}
