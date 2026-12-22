import { useQueryClient } from '@tanstack/react-query'
import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type CheckTrial, type CheckTrials, postJson } from '../api/client'
import { formatTime } from '../chat/resultText'
import { Verdict } from '../chat/Verdict'
import { DRAFTS } from './checkLists'
import { trialsKey } from './trialsKey'
import { Problem } from '../common/Problem'
import { asError } from '../common/asError'

interface Props {
  check: string
  version: number
  /** The registered servers, by name. */
  servers: string[]
  /** The server chosen, to try the check on or apply it to; empty before one is. */
  server: string
  onChoose: (server: string) => void
  /** The verdicts so far, the latest on each server: what administrators ran, or code (AGT-05). */
  seen: CheckTrials
}

/**
 * Runs a check the model wrote on the latest snapshot of a server, for the administrator to see
 * its verdict before applying it (SRV-04). The verdicts stay on this card: they never go into the
 * conversation, so the model does not learn them (AGT-04).
 */
export function TryCheck({ check, version, servers, server, onChoose, seen }: Props) {
  const { t } = useTranslation()
  const queries = useQueryClient()
  const field = useId()
  const [running, setRunning] = useState(false)
  const [error, setError] = useState<Error | null>(null)
  /** A run that judged nothing, which the server does not keep. */
  const [failed, setFailed] = useState<CheckTrial | null>(null)

  async function run() {
    setRunning(true)
    setError(null)
    setFailed(null)
    try {
      const trial = await postJson<CheckTrial>(`/api/checks/${encodeURIComponent(check)}/${version}/try`, { server })
      if (!trial.tried_at) return setFailed(trial)
      await queries.invalidateQueries({ queryKey: trialsKey(check, version) })
      // The list of drafts counts the verdicts too.
      await queries.invalidateQueries({ queryKey: DRAFTS })
    } catch (e) {
      setError(asError(e))
    } finally {
      setRunning(false)
    }
  }

  return (
    <section className="try-check" aria-label={t('activation.try.title')}>
      <h4>{t('activation.try.title')}</h4>
      <p>{t('activation.try.summary')}</p>
      {servers.length === 0 ? (
        <p>{t('activation.try.noServers')}</p>
      ) : (
        <div className="try-check-form">
          <label htmlFor={field}>{t('activation.try.server')}</label>
          <select id={field} value={server} disabled={running} onChange={(event) => onChoose(event.target.value)}>
            <option value="" disabled>
              {t('activation.try.choose')}
            </option>
            {servers.map((name) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
          </select>
          <button type="button" className="button" disabled={running || !server} onClick={() => void run()}>
            {running ? t('activation.try.running') : t('activation.try.run')}
          </button>
        </div>
      )}
      <ul className="result-list" aria-live="polite">
        {seen.trials.map((trial) => (
          <Trial key={trial.result.server} trial={trial} />
        ))}
        {failed && <Trial trial={failed} />}
      </ul>
      {error && (
        <Problem title={t('activation.try.failed')} error={error} />
      )}
    </section>
  )
}

/** One verdict, with what makes it say less than it seems. All of it is text (SEC-06). */
function Trial({ trial }: { trial: CheckTrial }) {
  const { t, i18n } = useTranslation()
  const { server, status, unknown } = trial.result
  return (
    <li>
      <code>{server}</code> <Verdict status={status} />
      {unknown && ` ${unknown.subject}: ${t(`unknownReasons.${unknown.reason}`)}${unknown.detail ? ` (${unknown.detail})` : ''}`}
      {trial.collected_at && (
        <span className="try-check-time"> {t('result.collected', { time: formatTime(trial.collected_at, i18n.language) })}</span>
      )}
      {trial.by_code && <p className="try-check-note">{t('activation.try.byCode')}</p>}
      {!trial.applies && <p className="try-check-note">{t('activation.try.elsewhere')}</p>}
      {!trial.tried_at && <p className="try-check-note">{t('activation.try.notRun')}</p>}
    </li>
  )
}
