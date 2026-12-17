import { Check, ChevronRight, CircleAlert, CircleCheck, CircleHelp, Copy, Trash2 } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { ConnectionTest, ServerSummary } from '../api/client'
import { authorizeCommand } from './authorizeCommand'

export type TestState =
  | { state: 'running' }
  | { state: 'done'; result: ConnectionTest }
  | { state: 'failed'; message: string }

interface Props {
  server: ServerSummary
  test: TestState | undefined
  /** Just registered: its key is shown open, as the next thing to do. */
  fresh?: boolean
  onTest: () => void
  onDelete: () => void
}

/**
 * One registered server, with its connection test. Names, systems and kernels come from the
 * registration and the server: they are shown as plain text, never as markup (SEC-06).
 */
export function ServerRow({ server, test, fresh = false, onTest, onDelete }: Props) {
  const { t } = useTranslation()
  const running = test?.state === 'running'
  return (
    <li className="server-row" aria-label={server.name}>
      <div className="server-head">
        <div className="server-id">
          <span className="server-name">{server.name}</span>
          <code className="server-target">
            {server.user}@{server.address}:{server.port}
          </code>
        </div>
        <div className="server-actions">
          <button type="button" className="button" disabled={running} onClick={onTest}>
            {running ? t('servers.testing') : t('servers.test')}
          </button>
          <button
            type="button"
            className="icon-button"
            aria-label={t('servers.delete', { name: server.name })}
            disabled={running}
            onClick={onDelete}
          >
            <Trash2 size={16} aria-hidden="true" />
          </button>
        </div>
      </div>
      {server.authorized_key && <AuthorizedKey user={server.user} line={server.authorized_key} open={fresh} />}
      {test && test.state !== 'running' && <TestResult test={test} />}
    </li>
  )
}

interface KeyProps {
  user: string
  line: string
  open: boolean
}

/**
 * The public line of the key the agent made for the server, and the command that authorizes it
 * (#115). The private key never reaches the browser (WEB-01).
 */
function AuthorizedKey({ user, line, open }: KeyProps) {
  const { t } = useTranslation()
  const panel = useRef<HTMLDetailsElement>(null)
  const command = authorizeCommand(user, line)
  // A server just registered is added at the end of the list, often out of sight.
  useEffect(() => {
    if (open) void panel.current?.scrollIntoView?.({ block: 'nearest' })
  }, [open])
  return (
    <details ref={panel} className="server-key" open={open}>
      <summary>
        <ChevronRight size={15} className="ask-chevron" aria-hidden="true" />
        {t('servers.key.title')}
      </summary>
      <p className="server-key-lead">{t('servers.key.lead')}</p>
      <dl className="server-key-values">
        <dt>{t('servers.key.line')}</dt>
        <dd>
          <code>{line}</code>
          <CopyText text={line} label={t('servers.key.copyLine')} />
        </dd>
        {command && (
          <>
            <dt>{t('servers.key.command')}</dt>
            <dd>
              <code>{command}</code>
              <CopyText text={command} label={t('servers.key.copyCommand')} />
            </dd>
          </>
        )}
      </dl>
    </details>
  )
}

function CopyText({ text, label }: { text: string; label: string }) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)
  return (
    <button
      type="button"
      className="icon-button"
      aria-label={copied ? t('servers.key.copied') : label}
      onClick={async () => {
        await navigator.clipboard.writeText(text)
        setCopied(true)
        setTimeout(() => setCopied(false), 1500)
      }}
    >
      {copied ? <Check size={15} aria-hidden="true" /> : <Copy size={15} aria-hidden="true" />}
    </button>
  )
}

function TestResult({ test }: { test: Exclude<TestState, { state: 'running' }> }) {
  const { t } = useTranslation()
  if (test.state === 'failed') {
    return (
      <p role="alert" className="server-result server-result-error">
        <CircleAlert size={16} aria-hidden="true" />
        {test.message}
      </p>
    )
  }
  const { result } = test
  if (result.connected) {
    return (
      <p role="status" className="server-result server-result-ok">
        <CircleCheck size={16} aria-hidden="true" />
        {t('servers.result.connected', { system: result.system ?? '', kernel: result.kernel ?? '' })}
      </p>
    )
  }
  // A connection that failed is an unknown result, with its reason (CHK-04).
  const reason = result.reason ? t(`unknownReasons.${result.reason}`) : ''
  return (
    <p role="status" className="server-result server-result-unknown">
      <CircleHelp size={16} aria-hidden="true" />
      <span>
        {t('servers.result.unknown', { reason })}
        {result.detail && <span className="server-detail">{result.detail}</span>}
      </span>
    </p>
  )
}
