import { CircleCheck, CircleHelp } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type ConnectionTest, postJson } from '../api/client'
import { asError } from '../common/asError'
import { Problem } from '../common/Problem'

/** Tries to connect to a server, and says what came of it (SRV-01). */
export function ConnectionTestPanel({ server }: { server: string }) {
  const { t } = useTranslation()
  const [running, setRunning] = useState(false)
  const [result, setResult] = useState<ConnectionTest | null>(null)
  const [error, setError] = useState<Error | null>(null)

  async function test() {
    setRunning(true)
    setResult(null)
    setError(null)
    try {
      setResult(await postJson<ConnectionTest>(`/api/servers/${encodeURIComponent(server)}/test`))
    } catch (e) {
      setError(asError(e))
    } finally {
      setRunning(false)
    }
  }

  return (
    <>
      <button type="button" className="button" disabled={running} onClick={() => void test()}>
        {running ? t('servers.testing') : t('servers.test')}
      </button>
      {error && <Problem title={t('servers.result.failed')} error={error} />}
      {result && <Result result={result} />}
    </>
  )
}

function Result({ result }: { result: ConnectionTest }) {
  const { t } = useTranslation()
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
