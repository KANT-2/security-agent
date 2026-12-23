import type { TFunction } from 'i18next'
import { type ReactNode, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { ServerReport } from '../api/client'
import { WhyVulnerable } from '../common/WhyVulnerable'
import { ExposureTag } from './ExposureTag'
import { byUrgency, exposureCounts, type FixableGroup, fixableGroups, kindCounts } from './findingCounts'
import { Fold } from './Fold'
import { SeverityTag } from './SeverityTag'
import { formatTime, reportStatus } from './resultText'
import { SuppressedItem } from './SuppressedItem'
import { splitSuppressed } from './suppressedResults'
import { fixLink } from './useRoute'
import { Verdict } from './Verdict'

/** A list with more items than this is folded, so one scan does not fill the chat. */
const FOLD_AFTER = 5
/** The packages with a fix shown before the rest is folded. */
const MOST_GROUPS = 10

/**
 * The verdicts on one server, as code made them (AGT-03). Server, package and check names and the
 * reasons are given as text, never as markup (SEC-06). A check run by itself gets no verdict on
 * the server: its own is in the list (CHK-04).
 *
 * Counts come first and long lists are folded. Malicious packages and checks are never folded, and
 * what can be fixed in a folded list is summed up by package and fixed version (2026-12-22).
 *
 * What an administrator suppressed is listed apart from the rest, folded when long, malicious or
 * not. How much there is always shows, and the server's verdict stays as it is (AGT-04).
 *
 * With `fixes`, for administrators, a vulnerability leads to where it is fixed. What is stored may
 * be newer than an old result: that page then says that it is not listed any more (#209).
 */
export function ReportView({ report, fixes = false }: { report: ServerReport; fixes?: boolean }) {
  const { t, i18n } = useTranslation()
  const { shown, groups: suppressed } = splitSuppressed(report)
  const malicious = shown.findings.filter((finding) => finding.malicious)
  const vulnerable = byUrgency(shown.findings.filter((finding) => !finding.malicious))
  const groups = fixableGroups(shown.findings)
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
      <Counts report={shown} suppressed={suppressed.length} />
      <ExposureCounts findings={shown.findings} />
      {malicious.length > 0 && (
        <List title={t('result.malicious')}>
          {malicious.map((finding) => (
            <li key={`${finding.advisory_id} ${finding.package} ${finding.location ?? ''}`}>
              <code>
                {finding.ecosystem}/{finding.package} {finding.version}
              </code>{' '}
              {finding.location && <span className="result-where">{finding.location} </span>}(<Advisory finding={finding} fixes={fixes} />)
              <Why id={finding.advisory_id} />
            </li>
          ))}
        </List>
      )}
      {groups.length > 0 && vulnerable.length > FOLD_AFTER && (
        <>
          <List title={t('result.fixable')}>
            {groups.slice(0, MOST_GROUPS).map((group) => (
              <GroupItem key={`${group.package} ${group.fixedVersion}`} group={group} server={fixes ? report.server : null} />
            ))}
          </List>
          {groups.length > MOST_GROUPS && (
            <Fold label={t('result.moreGroups', { n: number(groups.length - MOST_GROUPS, i18n.language) })}>
              {() => (
                <ul className="result-list">
                  {groups.slice(MOST_GROUPS).map((group) => (
                    <GroupItem key={`${group.package} ${group.fixedVersion}`} group={group} server={fixes ? report.server : null} />
                  ))}
                </ul>
              )}
            </Fold>
          )}
        </>
      )}
      <LongList title={t('result.vulnerabilities')} items={vulnerable}>
        {(finding) => (
          <li key={`${finding.advisory_id} ${finding.package} ${finding.location ?? ''}`}>
            <code>
              {finding.ecosystem}/{finding.package} {finding.version}
            </code>{' '}
            <Advisory finding={finding} fixes={fixes} /> 
            {finding.severity && (
              <>
                {' '}
                · <SeverityTag severity={finding.severity} loweredFrom={finding.lowered_from} />
              </>
            )}
            {finding.exposure && (
              <>
                {' '}
                · <ExposureTag exposure={finding.exposure} />
              </>
            )}{' '}
            · {fix(finding, t)}
            <Why id={finding.advisory_id} />
          </li>
        )}
      </LongList>
      {shown.check_results.length > 0 && (
        <List title={t('result.checks')}>
          {shown.check_results.map((result) => (
            <li key={`${result.check}@${result.version} ${result.status}`}>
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
      <LongList title={t('result.unknowns')} items={report.unknowns}>
        {(unknown) => (
          <li key={`${unknown.subject} ${unknown.reason}`}>
            {unknown.subject}: {t(`unknownReasons.${unknown.reason}`)}
            {unknown.detail ? ` (${unknown.detail})` : ''}
          </li>
        )}
      </LongList>
      {suppressed.length > 0 && (
        <>
          <LongList title={t('result.suppressed')} items={suppressed}>
            {(group) => <SuppressedItem key={`${group.suppressed.kind} ${group.suppressed.target}`} group={group} />}
          </LongList>
          <p className="result-note">{t('result.suppressedNote')}</p>
        </>
      )}
      {report.nvd_checked.length > 0 && (
        <>
          <LongList title={t('result.nvdChecked')} items={report.nvd_checked}>
            {(item) => (
              <li key={item}>
                <code>{item}</code>
              </li>
            )}
          </LongList>
          <p className="result-note">{t('result.nvdNote')}</p>
          <p className="result-note" lang="en">
            {t('result.nvdNotice')}
          </p>
        </>
      )}
      <LongList title={t('result.notCovered')} items={report.not_covered}>
        {(item) => (
          <li key={`${item.subject} ${item.detail}`}>
            {item.subject}
            {item.detail ? `: ${item.detail}` : ''}
          </li>
        )}
      </LongList>
    </section>
  )
}

/**
 * One line of how many of each there are, counted by code. Nothing found is not told as zero, and
 * what is suppressed is counted apart.
 */
function Counts({ report, suppressed }: { report: ServerReport; suppressed: number }) {
  const { t, i18n } = useTranslation()
  const counts = report.findings.length > 0 ? kindCounts(report.findings) : []
  const parts = [
    ...counts.map(({ kind, count }) => t(`result.counts.${kind}`, { n: number(count, i18n.language) })),
    ...(report.check_results.length > 0
      ? [t('result.counts.checks', { n: number(report.check_results.length, i18n.language) })]
      : []),
    ...(report.unknowns.length > 0
      ? [t('result.counts.unknowns', { n: number(report.unknowns.length, i18n.language) })]
      : []),
    ...(suppressed > 0 ? [t('result.counts.suppressed', { n: number(suppressed, i18n.language) })] : []),
  ]
  if (parts.length === 0) return null
  return <p className="result-counts">{parts.join(' · ')}</p>
}

/** How much is in what runs on the server (#99). Left out when that is known of nothing. */
function ExposureCounts({ findings }: { findings: ServerReport['findings'] }) {
  const { t, i18n } = useTranslation()
  const counts = exposureCounts(findings)
  if (!counts) return null
  const parts = (['inUse', 'unknown', 'notInUse'] as const)
    .map((key, n) => ({ key, count: counts[n] }))
    .filter(({ count }) => count > 0)
    .map(({ key, count }) => t(`exposure.${key}`, { n: number(count, i18n.language) }))
  return (
    <>
      <p className="result-counts">{parts.join(' · ')}</p>
      {counts[2] > 0 && <p className="result-note">{t('exposure.note')}</p>}
    </>
  )
}

/** Why it is vulnerable, read once someone asks. */
function Why({ id }: { id: string }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  return (
    <>
      {' '}
      <button type="button" className="why-open" aria-expanded={open} aria-label={t('why.of', { id })} onClick={() => setOpen(!open)}>
        {t('why.title')}
      </button>
      {open && <WhyVulnerable ids={[id]} />}
    </>
  )
}

function Advisory({ finding, fixes }: { finding: ServerReport['findings'][number]; fixes: boolean }) {
  if (!fixes) return finding.advisory_id
  return <a href={fixLink(finding.server, finding.advisory_id)}>{finding.advisory_id}</a>
}

/** With `server`, it leads to where the package is fixed or hidden. */
function GroupItem({ group, server }: { group: FixableGroup; server: string | null }) {
  const { t, i18n } = useTranslation()
  return (
    <li>
      <code>{group.package}</code> {t('result.groupCount', { n: number(group.count, i18n.language) })} ·{' '}
      {group.fixedVersion ? t('result.fixedIn', { version: group.fixedVersion }) : t('result.fixNoVersion')}
      {server && (
        <>
          {' '}
          <a href={fixLink(server, group.advisory)} aria-label={t('fix.openOf', { name: group.package })}>
            {t('fix.open')}
          </a>
        </>
      )}
    </li>
  )
}

/** Open when short, else folded under a button with its count. */
function LongList<T>({ title, items, children }: { title: string; items: T[]; children: (item: T) => ReactNode }) {
  const { t, i18n } = useTranslation()
  if (items.length === 0) return null
  if (items.length <= FOLD_AFTER) return <List title={title}>{items.map(children)}</List>
  return (
    <Fold label={t('result.fold', { title, n: number(items.length, i18n.language) })}>
      {() => <ul className="result-list">{items.map(children)}</ul>}
    </Fold>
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

function number(value: number, language: string): string {
  return value.toLocaleString(language)
}

function fix(finding: ServerReport['findings'][number], t: TFunction): string {
  if (finding.fix === 'available' && finding.fixed_version) return t('result.fixedIn', { version: finding.fixed_version })
  if (finding.fix === 'available') return t('result.fixNoVersion')
  if (finding.fix === 'ubuntu pro only') return t('result.proOnly')
  if (finding.fix === 'fixed upstream' && finding.fixed_version) return t('result.upstream', { version: finding.fixed_version })
  if (finding.fix === 'no version range') return t('result.noRange')
  return t('result.noFix')
}
