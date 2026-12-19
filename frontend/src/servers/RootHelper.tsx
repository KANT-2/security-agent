import { useQuery } from '@tanstack/react-query'
import { Ban, ChevronRight, CircleCheck, CircleHelp } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getJson, type RootDecision, type RootHelperScript } from '../api/client'
import { CopyText } from './CopyText'

interface Props {
  server: string
  /** Whether scheduled scans may read sshd's authentication records; null until decided. */
  decision: RootDecision | null
  onDecide: (decision: RootDecision) => Promise<void>
}

// Only scheduled scans read sshd's records, and they use only a permanent decision (SRV-05).
const CHOICES = ['always', 'deny'] as const

/**
 * The read helper of a server, and whether scheduled scans may read sshd's authentication records
 * with it to tell whether a snapshot can still be trusted (SRV-05, CHK-06). The script is the
 * agent's, built from the registration, and is fetched only when the panel is opened. The
 * administrator reviews it and runs it on the server: the agent installs nothing.
 */
export function RootHelper({ server, decision, onDecide }: Props) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const script = useQuery({
    queryKey: ['root-helper', server],
    queryFn: () => getJson<RootHelperScript>(`/api/servers/${encodeURIComponent(server)}/root-helper`),
    enabled: open,
  })
  const state = decision === 'always' || decision === 'deny' ? decision : 'none'

  async function decide(next: RootDecision) {
    setSaving(true)
    setError(null)
    try {
      await onDecide(next)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setSaving(false)
    }
  }

  return (
    <details className="server-key" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>
        <ChevronRight size={15} className="ask-chevron" aria-hidden="true" />
        {t('servers.helper.title')}
        <span className="server-helper-state">{t(`servers.helper.state.${state}`)}</span>
      </summary>
      <p className="server-key-lead">{t('servers.helper.lead')}</p>
      <dl className="server-key-values">
        <dt>{t('servers.helper.script')}</dt>
        <dd>
          {script.isSuccess ? (
            <>
              <pre className="server-script">{script.data.script}</pre>
              <CopyText text={script.data.script} label={t('servers.helper.copy')} />
            </>
          ) : script.isError ? (
            <span role="alert" className="ask-error">
              {t('servers.helper.failed', { reason: script.error.message })}
            </span>
          ) : (
            <span className="server-key-lead">{t('servers.helper.loading')}</span>
          )}
        </dd>
      </dl>
      <section className="server-sshd" aria-labelledby={`sshd-${server}`}>
        <h3 id={`sshd-${server}`} className="server-sshd-title">
          {t('servers.helper.sshd.title')}
        </h3>
        <p className="server-key-lead">{t('servers.helper.sshd.lead')}</p>
        <div className="root-choices">
          {CHOICES.map((choice) => (
            <button
              key={choice}
              type="button"
              className={choice === 'deny' ? 'button button-quiet' : 'button'}
              aria-pressed={state === choice}
              disabled={saving}
              onClick={() => void decide(choice)}
            >
              {t(`servers.helper.sshd.choice.${choice}`)}
            </button>
          ))}
        </div>
        <p
          className={
            state === 'always'
              ? 'ask-outcome ask-outcome-applied'
              : state === 'deny'
                ? 'ask-outcome ask-outcome-dismissed'
                : 'ask-outcome ask-outcome-waiting'
          }
        >
          {state === 'always' ? (
            <CircleCheck size={16} aria-hidden="true" />
          ) : state === 'deny' ? (
            <Ban size={16} aria-hidden="true" />
          ) : (
            <CircleHelp size={16} aria-hidden="true" />
          )}
          {t(`servers.helper.sshd.outcome.${state}`)}
        </p>
        {error && (
          <p role="alert" className="ask-error">
            {t('servers.helper.sshd.saveFailed', { reason: error })}
          </p>
        )}
      </section>
    </details>
  )
}
