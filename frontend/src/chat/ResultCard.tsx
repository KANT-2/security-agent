import type { TFunction } from 'i18next'
import { BellRing } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { PostedResult, ServerReport } from '../api/client'
import { AssistantText } from './AssistantText'
import { formatTime, reportStatus } from './resultText'
import { Verdict } from './Verdict'

interface Props {
  result: PostedResult
  postedAt: string | null
}

/**
 * What a scheduled scan posted in the main conversation (WEB-02). The verdicts are drawn from
 * what code made; the model's summary is shown apart, as text without HTML (AGT-03, SEC-06).
 * Server, package and check names are given as text, never as markup.
 */
export function ResultCard({ result, postedAt }: Props) {
  const { t, i18n } = useTranslation()
  const time = postedAt ? formatTime(postedAt, i18n.language) : null
  const failed = !!result.failure
  return (
    <article className="ask result-card" aria-label={t('result.label')}>
      <header className="ask-head">
        <span className="ask-icon" aria-hidden="true">
          <BellRing size={18} />
        </span>
        <div className="ask-title">
          <h3>{failed ? t('result.failedTitle') : t('result.title')}</h3>
          {time && <p>{t('result.posted', { time })}</p>}
        </div>
      </header>
      {failed ? (
        <p className="result-body">{t('result.failed', { failure: result.failure })}</p>
      ) : (
        <div className="result-body">
          <p className="result-made-by">{t('result.byCode')}</p>
          {result.reports.map((report) => (
            <ReportView key={report.server} report={report} />
          ))}
        </div>
      )}
      {!failed && <Summary result={result} />}
    </article>
  )
}

function ReportView({ report }: { report: ServerReport }) {
  const { t } = useTranslation()
  const malicious = report.findings.filter((finding) => finding.malicious)
  const vulnerable = report.findings.filter((finding) => !finding.malicious)
  return (
    <section className="result-server">
      <h4>
        <code>{report.server}</code> <Verdict status={reportStatus(report)} />
      </h4>
      {malicious.length > 0 && (
        <List title={t('result.malicious')}>
          {malicious.map((finding) => (
            <li key={`${finding.advisory_id} ${finding.package} ${finding.location ?? ''}`}>
              <code>
                {finding.ecosystem}/{finding.package} {finding.version}
              </code>{' '}
              {finding.location && <span className="result-where">{finding.location} </span>}({finding.advisory_id})
            </li>
          ))}
        </List>
      )}
      {vulnerable.length > 0 && (
        <List title={t('result.vulnerabilities')}>
          {vulnerable.map((finding) => (
            <li key={`${finding.advisory_id} ${finding.package} ${finding.location ?? ''}`}>
              <code>
                {finding.ecosystem}/{finding.package} {finding.version}
              </code>{' '}
              {finding.advisory_id} · {fix(finding, t)}
            </li>
          ))}
        </List>
      )}
      {report.check_results.length > 0 && (
        <List title={t('result.checks')}>
          {report.check_results.map((result) => (
            <li key={`${result.check}@${result.version}`}>
              <code>
                {result.check}@{result.version}
              </code>{' '}
              <Verdict status={result.status} />
              {result.unknown ? ` ${t(`unknownReasons.${result.unknown.reason}`)}` : ''}
              {result.detail ? ` (${result.detail})` : ''}
            </li>
          ))}
        </List>
      )}
      {report.unknowns.length > 0 && (
        <List title={t('result.unknowns')}>
          {report.unknowns.map((unknown) => (
            <li key={`${unknown.subject} ${unknown.reason}`}>
              {unknown.subject}: {t(`unknownReasons.${unknown.reason}`)}
              {unknown.detail ? ` (${unknown.detail})` : ''}
            </li>
          ))}
        </List>
      )}
    </section>
  )
}

function List({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <>
      <p className="result-heading">{title}</p>
      <ul className="result-list">{children}</ul>
    </>
  )
}

function Summary({ result }: { result: PostedResult }) {
  const { t } = useTranslation()
  if (!result.summary) {
    return <p className="result-summary-note">{t('result.noSummary', { note: result.note })}</p>
  }
  return (
    <section className="result-summary" aria-label={t('result.summary')}>
      <p className="result-heading">{t('result.summary')}</p>
      <div className="agent-text result-summary-text">
        <AssistantText text={result.summary} />
      </div>
      <p className="result-summary-note">{t('result.summaryNote')}</p>
    </section>
  )
}

function fix(finding: ServerReport['findings'][number], t: TFunction): string {
  if (finding.fix === 'available' && finding.fixed_version) return t('result.fixedIn', { version: finding.fixed_version })
  if (finding.fix === 'ubuntu pro only') return t('result.proOnly')
  return t('result.noFix')
}
