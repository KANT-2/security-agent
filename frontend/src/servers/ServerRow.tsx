import { CircleAlert, CircleCheck, CircleHelp, Trash2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { ConnectionTest, ServerSummary } from '../api/client'

export type TestState =
  | { state: 'running' }
  | { state: 'done'; result: ConnectionTest }
  | { state: 'failed'; message: string }

interface Props {
  server: ServerSummary
  test: TestState | undefined
  onTest: () => void
  onDelete: () => void
}

/**
 * One registered server, with its connection test. Names, systems and kernels come from the
 * registration and the server: they are shown as plain text, never as markup (SEC-06).
 */
export function ServerRow({ server, test, onTest, onDelete }: Props) {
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
      {test && test.state !== 'running' && <TestResult test={test} />}
    </li>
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
