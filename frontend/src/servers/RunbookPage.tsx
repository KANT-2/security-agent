import { useQuery } from '@tanstack/react-query'
import { ArrowLeft, ChevronRight } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getJson, type RunbookList } from '../api/client'
import { ExposureTag } from '../chat/ExposureTag'
import { SeverityTag } from '../chat/SeverityTag'
import { WorkBar } from '../chat/WorkBar'
import { RunbookDetails } from './RunbookDetails'
import { useWorkConversation } from './useWorkConversation'
import { workAccountQuery } from './workAccountQuery'

/** How many vulnerabilities are listed before there is a box to look for one. */
const SEARCHED = 10

interface Props {
  server: string
  /** The vulnerability a result led to: it is shown first and open. */
  advisory?: string | null
  onShell?: (server: string) => void
}

/**
 * Fixing a server by its runbooks, without a model (REM-01, AGT-03). Code made the list, the
 * notes and the commands from what the last scans found; an administrator runs each command
 * through the same approval as one a model proposed.
 */
export function RunbookPage({ server, advisory = null, onShell }: Props) {
  const { t } = useTranslation()
  const [asked, setAsked] = useState('')
  const list = useQuery({
    queryKey: ['runbooks', server],
    queryFn: () => getJson<RunbookList>(`/api/servers/${encodeURIComponent(server)}/runbooks`),
  })
  const account = useQuery(workAccountQuery(server))
  const work = useWorkConversation(server, advisory)
  const all = list.data?.vulnerabilities ?? []
  const words = asked.trim().toLowerCase()
  // A result may name it by a record of its distribution, and the list by its CVE.
  const wanted = all.find((v) => v.advisory_id === advisory || v.records.includes(advisory ?? ''))
  const shown = all
    .filter((v) => [v.advisory_id, ...v.records, ...v.packages].some((text) => text.toLowerCase().includes(words)))
    .sort((a, b) => Number(b === wanted) - Number(a === wanted))
  return (
    <div className="page">
      <div className="page-head">
        <a className="page-back" href="#/servers">
          <ArrowLeft size={15} aria-hidden="true" />
          {t('servers.title')}
        </a>
        <div className="section-head">
          <h1>{t('runbook.title', { server })}</h1>
          {account.data?.user && (
            <button type="button" className="button" disabled={work.starting} onClick={() => void work.start()}>
              {t('servers.work.start')}
            </button>
          )}
        </div>
        <p className="page-lead">{t('runbook.lead')}</p>
        {work.error && (
          <p role="alert" className="page-error">
            {work.error}
          </p>
        )}
      </div>
      <WorkBar server={server} runbook onShell={onShell} />
      <section>
        <h2>{t('runbook.vulnerabilities')}</h2>
        {list.isError && (
          <p role="alert" className="page-error">
            {t('runbook.failed', { reason: list.error.message })}
          </p>
        )}
        {list.isPending && <p className="page-note">{t('runbook.loading')}</p>}
        {list.data?.unsettled && (
          <p className="runbook-unsettled">
            {t('runbook.unsettled', { reason: t(`unknownReasons.${list.data.unsettled as 'incomplete'}`) })}
          </p>
        )}
        {list.isSuccess && all.length === 0 && <p className="page-note">{t('runbook.none')}</p>}
        {advisory && list.isSuccess && !wanted && (
          <p role="status" className="runbook-unsettled">
            {t('runbook.notListed', { advisory })}
          </p>
        )}
        {all.length > SEARCHED && (
          <input
            type="search"
            className="runbook-search"
            aria-label={t('runbook.search')}
            placeholder={t('runbook.search')}
            value={asked}
            onChange={(event) => setAsked(event.target.value)}
          />
        )}
        {all.length > 0 && shown.length === 0 && <p className="page-note">{t('runbook.noMatch')}</p>}
        <ul className="runbook-list">
          {shown.map((v) => (
            <li key={v.advisory_id}>
              <Vulnerability server={server} advisory={v.advisory_id} open={v === wanted}>
                <strong>{v.advisory_id}</strong>
                <span>{v.packages.join(', ')}</span>
                {!v.malicious && <SeverityTag severity={v.severity} />}
                {v.exposure && <ExposureTag exposure={v.exposure} />}
                {v.malicious && <span className="runbook-tag runbook-tag-alarm">{t('runbook.malicious')}</span>}
                {!v.malicious && !v.fixable && <span className="runbook-tag">{t('runbook.noFix')}</span>}
                {v.suppressed && <span className="runbook-tag">{t('runbook.suppressed')}</span>}
              </Vulnerability>
            </li>
          ))}
        </ul>
      </section>
    </div>
  )
}

interface VulnerabilityProps {
  server: string
  advisory: string
  /** Whether it starts open. */
  open: boolean
  children: React.ReactNode
}

/** One vulnerability. Its runbook is read only when it is opened, and stays while it is closed. */
function Vulnerability({ server, advisory, open, children }: VulnerabilityProps) {
  const [opened, setOpened] = useState(open)
  return (
    <details className="server-key" open={open} onToggle={(event) => event.currentTarget.open && setOpened(true)}>
      <summary>
        <ChevronRight size={15} className="ask-chevron" aria-hidden="true" />
        <span className="runbook-summary">{children}</span>
      </summary>
      {opened && <RunbookDetails server={server} advisory={advisory} />}
    </details>
  )
}
