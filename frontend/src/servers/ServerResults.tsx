import { useQuery } from '@tanstack/react-query'
import { CircleCheck, CircleHelp } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getJson, type PackageFix, type ServerFixes, type ServerReport, type StoredResults } from '../api/client'
import { Fold } from '../chat/Fold'
import { ReportView } from '../chat/ReportView'
import { splitSuppressed } from '../chat/suppressedResults'
import { serverLink } from '../chat/useRoute'
import { Notice } from '../checks/Notice'
import { type Level, levelOf } from '../common/level'
import { LevelChips } from '../common/LevelChips'
import { Pager } from '../common/Pager'
import { Empty } from '../common/Empty'
import { Problem } from '../common/Problem'
import { SearchBox } from '../common/SearchBox'
import { usePaged } from '../common/usePaged'
import { FixItem } from './FixItem'
import { IgnoreForm } from './IgnoreForm'

/** How many packages to fix a page has. More than this can also be searched. */
export const FIX_PAGE = 10

interface Props {
  server: string
  /** The vulnerability a link led to: its package comes first and open. */
  advisory?: string | null
  onShell?: (server: string) => void
}

const keyOf = (fix: PackageFix) => `${fix.ecosystem} ${fix.package} ${fix.version} ${fix.location ?? ''}`
const names = (fix: PackageFix) => [fix.package, ...fix.advisories, ...fix.records]

/**
 * What the last scans of a server found, by what to do about it: the packages to fix, the checks
 * that failed, and what nobody could tell (CHK-04). Code made all of it, without a model (AGT-03).
 */
export function ServerResults({ server, advisory = null, onShell }: Props) {
  const { t } = useTranslation()
  const base = `/api/servers/${encodeURIComponent(server)}`
  const fixes = useQuery({ queryKey: ['server-fixes', server], queryFn: () => getJson<ServerFixes>(`${base}/fixes`) })
  const stored = useQuery({ queryKey: ['server-results', server], queryFn: () => getJson<StoredResults>(`${base}/results`) })
  const [asked, setAsked] = useState('')
  const [level, setLevel] = useState<Level | 'all'>('all')
  const [said, setSaid] = useState<string | null>(null)
  const all = fixes.data?.packages ?? []
  // A result may name a vulnerability by a record of its distribution, and the list by its CVE.
  const led = advisory ? all.find((fix) => names(fix).includes(advisory)) : undefined
  // One is open at a time: each has the passphrase of the work account above its commands.
  const [picked, setPicked] = useState<string | null | undefined>(undefined)
  const open = picked === undefined ? (led ? keyOf(led) : null) : picked
  const words = asked.trim().toLowerCase()
  const named = all
    .filter((fix) => names(fix).some((text) => text.toLowerCase().includes(words)))
    .sort((a, b) => Number(b === led) - Number(a === led))
  const found = level === 'all' ? named : named.filter((fix) => levelOf(fix) === level)
  const { shown, pager } = usePaged(found, FIX_PAGE, `${level} ${words}`)
  const report = stored.data?.report
  const failed = report ? splitSuppressed(report).shown.check_results.filter((result) => result.status === 'vulnerable') : []
  const never = stored.isSuccess && !report
  // Nothing to fix among what was read is not the same as nothing to fix (CHK-04).
  const partial = never || Boolean(fixes.data?.unsettled) || Boolean(report?.unknowns.length)
  return (
    <>
      <Notice text={said} />
      <section aria-labelledby="server-fixes">
        <h2 id="server-fixes">{t('fix.title')}</h2>
        {fixes.isPending && <p className="page-note">{t('history.loading')}</p>}
        {fixes.isError && (
          <Problem title={t('fix.failed')} error={fixes.error} onRetry={() => fixes.refetch()} retrying={fixes.isFetching} />
        )}
        {fixes.data?.unsettled && (
          <p className="runbook-unsettled">
            {t('runbook.unsettled', { reason: t(`unknownReasons.${fixes.data.unsettled as 'incomplete'}`) })}
          </p>
        )}
        {fixes.isSuccess && stored.isSuccess && all.length === 0 && (
          <Empty
            unknown={partial}
            icon={partial ? CircleHelp : CircleCheck}
            title={t(never ? 'history.neverJudged' : failed.length > 0 ? 'fix.noPackages' : 'fix.none')}
          >
            {never ? t('history.neverJudgedNext') : partial && t('fix.nonePartial')}
          </Empty>
        )}
        {advisory && fixes.isSuccess && !led && (
          <p role="status" className="runbook-unsettled">
            {t('runbook.notListed', { advisory })}
          </p>
        )}
        {all.length > FIX_PAGE && (
          <div className="list-tools">
            <SearchBox label={t('fix.search')} value={asked} onChange={setAsked} />
            <LevelChips items={named} value={level} onChange={setLevel} />
          </div>
        )}
        {all.length > 0 && shown.length === 0 && <p className="page-note">{t('list.noMatch')}</p>}
        <ul className="fix-list">
          {shown.map((fix) => (
            <FixItem
              key={keyOf(fix)}
              server={server}
              fix={fix}
              advisory={fix === led ? advisory : null}
              open={open === keyOf(fix)}
              onOpen={(next) => setPicked(next ? keyOf(fix) : null)}
              onIgnored={setSaid}
              onShell={onShell}
            />
          ))}
        </ul>
        <Pager {...pager} />
      </section>
      {failed.length > 0 && <FailedChecks server={server} results={failed} onIgnored={setSaid} />}
      {stored.isError && (
        <Problem title={t('history.nowFailed')} error={stored.error} onRetry={() => stored.refetch()} retrying={stored.isFetching} />
      )}
      {report && report.unknowns.length > 0 && <Unknowns server={server} unknowns={report.unknowns} />}
      {report && (
        <section aria-label={t('fix.everything')}>
          <Fold label={t('fix.everything')}>{() => <ReportView report={report} fixes />}</Fold>
        </section>
      )}
    </>
  )
}

interface FailedProps {
  server: string
  results: ServerReport['check_results']
  onIgnored: (said: string) => void
}

/** The checks that found the server vulnerable: settings to change, not packages to update. */
function FailedChecks({ server, results, onIgnored }: FailedProps) {
  const { t } = useTranslation()
  const [ignoring, setIgnoring] = useState<string | null>(null)
  const { shown, pager } = usePaged(results, FIX_PAGE)
  return (
    <section aria-labelledby="server-checks">
      <h2 id="server-checks">{t('fix.checks')}</h2>
      <ul className="fix-list">
        {shown.map(({ check, version, detail }) => (
          <li key={check} className="fix-row" aria-label={check}>
            <div className="fix-head">
              <div className="fix-about">
                <h3>{check}</h3>
                <p>{detail || t('checks.version', { version: version ?? 1 })}</p>
              </div>
              <button type="button" className="button button-quiet" aria-expanded={ignoring === check} aria-label={t('fix.ignoreOf', { name: check })} onClick={() => setIgnoring(ignoring === check ? null : check)}>
                {t('fix.ignore.open')}
              </button>
              <a className="button" href={`#/checks/${encodeURIComponent(check)}`} aria-label={t('fix.checkOf', { name: check })}>
                {t('fix.check')}
              </a>
            </div>
            {ignoring === check && (
              <IgnoreForm server={server} name={check} kind="check" targets={[check]} onDone={onIgnored} onCancel={() => setIgnoring(null)} />
            )}
          </li>
        ))}
      </ul>
      <Pager {...pager} />
    </section>
  )
}

const NEEDS_ROOT = new Set(['root required', 'permission denied'])

/** What could not be told, by why: never shown as fine (CHK-04). */
function Unknowns({ server, unknowns }: { server: string; unknowns: ServerReport['unknowns'] }) {
  const { t } = useTranslation()
  const reasons = [...new Set(unknowns.map((unknown) => unknown.reason))]
  return (
    <section aria-labelledby="server-unknowns">
      <h2 id="server-unknowns">{t('fix.unknowns', { n: unknowns.length })}</h2>
      <ul className="unknown-list">
        {reasons.map((reason) => {
          const items = unknowns.filter((unknown) => unknown.reason === reason)
          return (
            <li key={reason}>
              <Fold label={t('result.fold', { title: t(`unknownReasons.${reason}`), n: items.length })}>
                {() => (
                  <ul className="result-list">
                    {items.map((unknown) => (
                      <li key={`${unknown.subject} ${unknown.detail}`}>
                        {unknown.subject}
                        {unknown.detail ? ` (${unknown.detail})` : ''}
                      </li>
                    ))}
                  </ul>
                )}
              </Fold>
              {NEEDS_ROOT.has(reason) && (
                <a className="button" href={serverLink(server, 'settings')}>
                  {t('fix.allowRoot')}
                </a>
              )}
            </li>
          )
        })}
      </ul>
    </section>
  )
}
