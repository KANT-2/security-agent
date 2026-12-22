import { Ban, CircleCheck, Clock, KeyRound } from 'lucide-react'
import { useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import type { RootDecision } from '../api/client'
import type { RootFile, RootRequest } from '../api/events'
import { Problem } from '../common/Problem'
import { asError } from '../common/asError'

interface Props {
  request: RootRequest
  decisions: Partial<Record<string, RootDecision>>
  skipped: boolean
  onDecide: (fact: string, decision: RootDecision) => Promise<void>
  /** Whether the user is an administrator: only they decide; others see it waiting (WEB-01). */
  canDecide?: boolean
}

const CHOICES: RootDecision[] = ['once', 'always', 'deny']

/**
 * Files a scan could read only as root, for the user to decide on one by one (SRV-05).
 *
 * Everything on it comes from the fact catalog and the server registration, none of it from the
 * model: the agent's explanation stays in its own message above. Each decision is saved through
 * the server API before the conversation goes on (SEC-06).
 */
export function RootRequestCard({ request, decisions, skipped, onDecide, canDecide = true }: Props) {
  const { t } = useTranslation()
  const { server, files } = request
  const settled = skipped || files.every((file) => decisions[file.fact])
  return (
    <article className={settled ? 'ask ask-settled' : 'ask'} aria-label={t('root.label', { server })}>
      <header className="ask-head">
        <span className="ask-icon" aria-hidden="true">
          {settled ? <CircleCheck size={18} /> : <KeyRound size={18} />}
        </span>
        {/* The server name is given as the content of a component, never as a Trans value, so
            it stays plain text (SEC-06). */}
        <div className="ask-title">
          <h3>
            <Trans i18nKey="root.title" components={{ server: <code>{server}</code> }} />
          </h3>
          <p>{t('root.summary')}</p>
        </div>
      </header>
      <ul className="root-files">
        {files.map((file) => (
          <FileRow
            key={file.fact}
            file={file}
            decision={decisions[file.fact]}
            skipped={skipped}
            canDecide={canDecide}
            onDecide={(decision) => onDecide(file.fact, decision)}
          />
        ))}
      </ul>
      <p className="ask-source">{t('root.source')}</p>
    </article>
  )
}

interface RowProps {
  file: RootFile
  decision: RootDecision | undefined
  skipped: boolean
  canDecide: boolean
  onDecide: (decision: RootDecision) => Promise<void>
}

function FileRow({ file, decision, skipped, canDecide, onDecide }: RowProps) {
  const { t } = useTranslation()
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<Error | null>(null)

  async function decide(next: RootDecision) {
    setSaving(true)
    setError(null)
    try {
      await onDecide(next)
    } catch (e) {
      setError(asError(e))
    } finally {
      setSaving(false)
    }
  }

  return (
    <li className="root-file" role="group" aria-label={file.path}>
      <div>
        <code className="root-path">{file.path}</code>
        <p className="root-fact">
          {t('root.fact')} <code>{file.fact}</code>
        </p>
      </div>
      {decision ? (
        <Outcome decision={decision} />
      ) : skipped ? (
        <p className="ask-outcome ask-outcome-waiting">
          <Clock size={16} aria-hidden="true" />
          {t('root.outcome.skipped')}
        </p>
      ) : !canDecide ? (
        <p className="ask-outcome ask-outcome-waiting">
          <Clock size={16} aria-hidden="true" />
          {t('root.adminDecides')}
        </p>
      ) : (
        <div className="root-choices">
          {CHOICES.map((choice) => (
            <button
              key={choice}
              type="button"
              className={choice === 'deny' ? 'button button-quiet' : 'button'}
              disabled={saving}
              onClick={() => decide(choice)}
            >
              {t(`root.choice.${choice}`)}
            </button>
          ))}
        </div>
      )}
      {error && (
        <Problem title={t('root.saveFailed')} error={error} />
      )}
    </li>
  )
}

function Outcome({ decision }: { decision: RootDecision }) {
  const { t } = useTranslation()
  const denied = decision === 'deny'
  return (
    <p className={denied ? 'ask-outcome ask-outcome-dismissed' : 'ask-outcome ask-outcome-applied'}>
      {denied ? <Ban size={16} aria-hidden="true" /> : <CircleCheck size={16} aria-hidden="true" />}
      {t(`root.outcome.${decision}`)}
    </p>
  )
}
