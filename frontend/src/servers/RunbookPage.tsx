import { useQuery } from '@tanstack/react-query'
import { ArrowLeft, ChevronRight } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getJson, type RunbookList } from '../api/client'
import { WorkBar } from '../chat/WorkBar'
import { RunbookDetails } from './RunbookDetails'
import { useWorkConversation } from './useWorkConversation'
import { workAccountQuery } from './workAccountQuery'

/** How many vulnerabilities are listed before there is a box to look for one. */
const SEARCHED = 10

/**
 * Fixing a server by its runbooks, without a model (REM-01, AGT-03). Code made the list, the
 * notes and the commands from what the last scans found; an administrator runs each command
 * through the same approval as one a model proposed.
 */
export function RunbookPage({ server, onShell }: { server: string; onShell?: (server: string) => void }) {
  const { t } = useTranslation()
  const [asked, setAsked] = useState('')
  const list = useQuery({
    queryKey: ['runbooks', server],
    queryFn: () => getJson<RunbookList>(`/api/servers/${encodeURIComponent(server)}/runbooks`),
  })
  const account = useQuery(workAccountQuery(server))
  const work = useWorkConversation(server)
  const all = list.data?.vulnerabilities ?? []
  const words = asked.trim().toLowerCase()
  const shown = all.filter((v) => [v.advisory_id, ...v.packages].some((text) => text.toLowerCase().includes(words)))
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
              <Vulnerability server={server} advisory={v.advisory_id}>
                <strong>{v.advisory_id}</strong>
                <span>{v.packages.join(', ')}</span>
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

/** One vulnerability. Its runbook is read only when it is opened, and stays while it is closed. */
function Vulnerability({ server, advisory, children }: { server: string; advisory: string; children: React.ReactNode }) {
  const [opened, setOpened] = useState(false)
  return (
    <details className="server-key" onToggle={(event) => event.currentTarget.open && setOpened(true)}>
      <summary>
        <ChevronRight size={15} className="ask-chevron" aria-hidden="true" />
        <span className="runbook-summary">{children}</span>
      </summary>
      {opened && <RunbookDetails server={server} advisory={advisory} />}
    </details>
  )
}
