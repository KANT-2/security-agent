import { ChevronRight, CircleAlert, CircleHelp, LoaderCircle } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { postJson, type RootDecision, type RootGrantSummary, type ServerScanView } from '../api/client'
import { ReportView } from '../chat/ReportView'
import { RootRequestCard } from '../chat/RootRequestCard'
import { formatTime } from '../chat/resultText'
import { Verdict } from '../chat/Verdict'

interface Props {
  server: string
  scan: ServerScanView
  /** Show what it found without a click. */
  open: boolean
  onAgain: () => void
}

/**
 * How far the scan an administrator started is, and what it found (#209). Code made the verdicts,
 * without a model (AGT-03).
 */
export function ServerScanResult({ server, scan, open, onAgain }: Props) {
  const { t, i18n } = useTranslation()
  const started = formatTime(scan.started_at, i18n.language)
  const by = scan.started_by ? t('servers.scan.by', { time: started, login: scan.started_by }) : started
  if (scan.state === 'running') {
    return (
      <p role="status" className="server-result server-scan-running">
        <LoaderCircle size={16} aria-hidden="true" />
        <span>
          {t(`servers.scan.stage.${scan.stage ?? 'collecting'}`)}
          <span className="server-scan-note">{t('servers.scan.leave')}</span>
        </span>
      </p>
    )
  }
  if (scan.state === 'lost') {
    return (
      <p role="status" className="server-result server-result-unknown">
        <CircleHelp size={16} aria-hidden="true" />
        {t('servers.scan.lost', { started: by })}
      </p>
    )
  }
  const files = scan.root_files ?? []
  return (
    <>
      {scan.state === 'failed' ? (
        <p role="alert" className="server-result server-result-error">
          <CircleAlert size={16} aria-hidden="true" />
          {t('servers.scan.failed', { started: by, failure: scan.failure })}
        </p>
      ) : (
        <p role="status" className="server-result server-scan-done">
          <span>{t('servers.scan.done', { started: by })}</span>
          {scan.verdict && <Verdict status={scan.verdict} />}
        </p>
      )}
      {scan.report ? (
        <details className="server-key" open={open}>
          <summary>
            <ChevronRight size={15} className="ask-chevron" aria-hidden="true" />
            {t('servers.scan.result')}
          </summary>
          <p className="server-key-lead">{t('servers.scan.byCode')}</p>
          <ReportView report={scan.report} fixes />
        </details>
      ) : (
        scan.state === 'finished' && <p className="server-scan-note">{t('servers.scan.gone')}</p>
      )}
      {/* A new scan asks again, so its decisions start over. */}
      {files.length > 0 && (
        <RootFiles key={scan.started_at} server={server} files={files} open={open} onAgain={onAgain} />
      )}
    </>
  )
}

interface RootFilesProps {
  server: string
  files: NonNullable<ServerScanView['root_files']>
  open: boolean
  onAgain: () => void
}

/** The files the scan could not read without leave, decided through the servers API (SRV-05). */
function RootFiles({ server, files, open, onAgain }: RootFilesProps) {
  const { t } = useTranslation()
  const [decisions, setDecisions] = useState<Partial<Record<string, RootDecision>>>({})
  const allowed = Object.values(decisions).some((decision) => decision !== 'deny')

  async function decide(fact: string, decision: RootDecision) {
    const path = `/api/servers/${encodeURIComponent(server)}/root/${encodeURIComponent(fact)}`
    await postJson<RootGrantSummary>(path, { decision })
    setDecisions((current) => ({ ...current, [fact]: decision }))
  }

  return (
    <details className="server-key" open={open}>
      <summary>
        <ChevronRight size={15} className="ask-chevron" aria-hidden="true" />
        {t('servers.scan.rootFiles', { n: files.length })}
      </summary>
      <RootRequestCard
        request={{ id: server, type: 'root', server, files }}
        decisions={decisions}
        skipped={false}
        onDecide={decide}
      />
      {allowed && (
        <p className="server-scan-again">
          {t('servers.scan.allowed')}
          <button type="button" className="button" onClick={onAgain}>
            {t('servers.scan.again')}
          </button>
        </p>
      )}
    </details>
  )
}
