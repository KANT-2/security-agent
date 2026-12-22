import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { getJson, type RunbookCommandView, type RunbookView } from '../api/client'
import { OtherServers } from './OtherServers'
import { RunbookCommand } from './RunbookCommand'
import { RunbookEffects } from './RunbookEffects'
import { RunbookExplain } from './RunbookExplain'
import { Problem } from '../common/Problem'

/** The runbook of one vulnerability: what code wrote, as text, with a way to run each command. */
export function RunbookDetails({ server, advisory }: { server: string; advisory: string }) {
  const { t } = useTranslation()
  const path = `/api/servers/${encodeURIComponent(server)}/runbook`
  const runbook = useQuery({
    queryKey: ['runbook', server, advisory],
    queryFn: () => getJson<RunbookView>(`${path}?advisory_id=${encodeURIComponent(advisory)}`),
  })
  if (runbook.isError) {
    return (
      <Problem title={t('runbook.failed')} error={runbook.error} onRetry={() => runbook.refetch()} retrying={runbook.isFetching} />
    )
  }
  if (!runbook.data) return <p className="page-note">{t('runbook.loading')}</p>
  const { malicious, steps, restart, restart_notes, response, others, not_known } = runbook.data
  const commands = (list: RunbookCommandView[]) =>
    list.map((command, index) => (
      <div key={command.position} className="runbook-command">
        {/* The same words once above the commands they belong to. */}
        {list[index - 1]?.kind !== command.kind && <h4>{t(`runbook.kind.${command.kind}`)}</h4>}
        <RunbookCommand server={server} advisory={advisory} command={command} />
      </div>
    ))
  return (
    <div className="runbook">
      {malicious && <p className="command-warning">{t('runbook.maliciousLead')}</p>}
      {steps.map((step, index) => (
        <section key={index}>
          <h3>
            {step.package} {step.installed_version}
            {!malicious && ` → ${step.fixed_version ?? t('runbook.noFixedVersion')}`}
          </h3>
          <RunbookEffects effect={step.effect} malicious={malicious} />
          <Notes notes={step.notes} />
          {commands(step.commands)}
        </section>
      ))}
      {response.length > 0 && (
        <section>
          <h3>{t('runbook.response')}</h3>
          <Notes notes={response} />
        </section>
      )}
      {(restart.length > 0 || restart_notes.length > 0) && (
        <section>
          <h3>{t('runbook.restart')}</h3>
          <Notes notes={restart_notes} />
          {commands(restart)}
        </section>
      )}
      <p className="page-note">
        {t('runbook.check')} <a href="#/servers">{t('runbook.toScan')}</a>
      </p>
      <OtherServers advisory={advisory} others={others} notKnown={not_known} />
      <RunbookExplain server={server} advisory={advisory} />
    </div>
  )
}

function Notes({ notes }: { notes: string[] }) {
  if (notes.length === 0) return null
  return (
    <ul className="runbook-notes">
      {notes.map((note) => (
        <li key={note}>{note}</li>
      ))}
    </ul>
  )
}
