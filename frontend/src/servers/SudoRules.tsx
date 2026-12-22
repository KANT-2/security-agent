import { useQuery } from '@tanstack/react-query'
import { Ban, ChevronRight, CircleCheck, CircleHelp } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getJson, type RootDecision, type SudoRulesText } from '../api/client'
import { CopyText } from './CopyText'
import { Problem } from '../common/Problem'
import { asError } from '../common/asError'

/** What is read as root besides files, each with its own decision on the server. */
export type RootUse = 'sshd' | 'settings' | 'containers' | 'libraries'

interface Props {
  server: string
  /** Whether scheduled scans may read sshd's authentication records; null until decided. */
  logins: RootDecision | null
  /** Whether scans may read the settings sshd uses; null until decided. */
  settings: RootDecision | null
  /** Whether scans may read the package lists of running containers; null until decided. */
  containers: RootDecision | null
  /** Whether scans may look for library names in folders the scan account cannot read; null until decided. */
  libraries: RootDecision | null
  onDecide: (use: RootUse, decision: RootDecision) => Promise<void>
}

// Both are read without asking anyone, so only a permanent decision counts (SRV-05).
const CHOICES = ['always', 'deny'] as const

type State = 'none' | 'always' | 'deny'

function stateOf(decision: RootDecision | null): State {
  return decision === 'always' || decision === 'deny' ? decision : 'none'
}

/**
 * The sudo rules of a server, and what may be read as root besides files: sshd's authentication
 * records, for scheduled scans to tell whether a snapshot can still be trusted (CHK-06), and the
 * settings sshd uses (CHK-01), and the packages in running containers (CHK-07). The rules are the agent's, built from the registration and the
 * catalog, and are fetched only when the panel is opened. Each names one program and all its
 * arguments. The administrator reviews them and puts them on the server with visudo: nothing
 * is installed (SRV-05).
 */
export function SudoRules({ server, logins, settings, containers, libraries, onDecide }: Props) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const rules = useQuery({
    queryKey: ['sudo-rules', server],
    queryFn: () => getJson<SudoRulesText>(`/api/servers/${encodeURIComponent(server)}/sudo-rules`),
    enabled: open,
  })

  return (
    <details className="server-key" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>
        <ChevronRight size={15} className="ask-chevron" aria-hidden="true" />
        {t('servers.sudo.title')}
        <span className="server-helper-state">{t(`servers.sudo.state.${stateOf(logins)}`)}</span>
        <span className="server-helper-state">{t(`servers.sudo.settingsState.${stateOf(settings)}`)}</span>
        <span className="server-helper-state">{t(`servers.sudo.containersState.${stateOf(containers)}`)}</span>
        <span className="server-helper-state">{t(`servers.sudo.librariesState.${stateOf(libraries)}`)}</span>
      </summary>
      <p className="server-key-lead">{t('servers.sudo.lead')}</p>
      {rules.isSuccess ? (
        <dl className="server-key-values">
          <dt>{t('servers.sudo.command')}</dt>
          <dd>
            <code>visudo -f {rules.data.file}</code>
            <CopyText text={`visudo -f ${rules.data.file}`} label={t('servers.sudo.copyCommand')} />
          </dd>
          <dd className="server-key-note">{t('servers.sudo.commandHint')}</dd>
          <dt>{t('servers.sudo.rules')}</dt>
          <dd>
            <pre className="server-script">{rules.data.rules}</pre>
            <CopyText text={rules.data.rules} label={t('servers.sudo.copy')} />
          </dd>
          <dd className="server-key-note">{t('servers.sudo.rulesHint')}</dd>
        </dl>
      ) : rules.isError ? (
        <Problem title={t('servers.sudo.failed')} error={rules.error} onRetry={() => rules.refetch()} retrying={rules.isFetching} />
      ) : (
        <p className="server-key-lead">{t('servers.sudo.loading')}</p>
      )}
      <RootUseDecision server={server} use="sshd" state={stateOf(logins)} onDecide={onDecide} />
      <RootUseDecision server={server} use="settings" state={stateOf(settings)} onDecide={onDecide} />
      <RootUseDecision server={server} use="containers" state={stateOf(containers)} onDecide={onDecide} />
      <RootUseDecision server={server} use="libraries" state={stateOf(libraries)} onDecide={onDecide} />
    </details>
  )
}

interface DecisionProps {
  server: string
  use: RootUse
  state: State
  onDecide: (use: RootUse, decision: RootDecision) => Promise<void>
}

/** One thing that may be read as root, with the administrator's choice of always or deny. */
function RootUseDecision({ server, use, state, onDecide }: DecisionProps) {
  const { t } = useTranslation()
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<Error | null>(null)
  const id = `${use}-${server}`

  async function decide(next: RootDecision) {
    setSaving(true)
    setError(null)
    try {
      await onDecide(use, next)
    } catch (e) {
      setError(asError(e))
    } finally {
      setSaving(false)
    }
  }

  return (
    <section className="server-sshd" aria-labelledby={id}>
      <h3 id={id} className="server-sshd-title">
        {t(`servers.sudo.${use}.title`)}
      </h3>
      <p className="server-key-lead">{t(`servers.sudo.${use}.lead`)}</p>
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
            {t(`servers.sudo.${use}.choice.${choice}`)}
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
        {t(`servers.sudo.${use}.outcome.${state}`)}
      </p>
      {error && (
        <Problem title={t(`servers.sudo.${use}.saveFailed`)} error={error} />
      )}
    </section>
  )
}
