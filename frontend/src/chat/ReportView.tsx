import type { TFunction } from 'i18next'
import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import type { ServerReport } from '../api/client'
import { formatTime, reportStatus } from './resultText'
import { Verdict } from './Verdict'

/**
 * The verdicts on one server, as code made them (AGT-03). Server, package and check names and the
 * reasons are given as text, never as markup (SEC-06). A check run by itself gets no verdict on
 * the server: its own is in the list (CHK-04).
 */
export function ReportView({ report }: { report: ServerReport }) {
  const { t, i18n } = useTranslation()
  const malicious = report.findings.filter((finding) => finding.malicious)
  const vulnerable = report.findings.filter((finding) => !finding.malicious)
  return (
    <section className="result-server">
      <h4>
        <code>{report.server}</code>{' '}
        {report.only_checks ? (
          <span className="result-only">{t('result.onlyChecks')}</span>
        ) : (
          <Verdict status={reportStatus(report)} />
        )}
        {report.collected_at && (
          <span className="result-collected">
            {t('result.collected', { time: formatTime(report.collected_at, i18n.language) })}
          </span>
        )}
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
      {report.nvd_checked.length > 0 && (
        <>
          <List title={t('result.nvdChecked')}>
            {report.nvd_checked.map((item) => (
              <li key={item}>
                <code>{item}</code>
              </li>
            ))}
          </List>
          <p className="result-note">{t('result.nvdNote')}</p>
          <p className="result-note" lang="en">
            {t('result.nvdNotice')}
          </p>
        </>
      )}
      {report.not_covered.length > 0 && (
        <List title={t('result.notCovered')}>
          {report.not_covered.map((item) => (
            <li key={`${item.subject} ${item.detail}`}>
              {item.subject}
              {item.detail ? `: ${item.detail}` : ''}
            </li>
          ))}
        </List>
      )}
    </section>
  )
}

function List({ title, children }: { title: string; children: ReactNode }) {
  return (
    <>
      <p className="result-heading">{title}</p>
      <ul className="result-list">{children}</ul>
    </>
  )
}

function fix(finding: ServerReport['findings'][number], t: TFunction): string {
  if (finding.fix === 'available' && finding.fixed_version) return t('result.fixedIn', { version: finding.fixed_version })
  if (finding.fix === 'ubuntu pro only') return t('result.proOnly')
  if (finding.fix === 'fixed upstream' && finding.fixed_version) return t('result.upstream', { version: finding.fixed_version })
  if (finding.fix === 'no version range') return t('result.noRange')
  return t('result.noFix')
}
