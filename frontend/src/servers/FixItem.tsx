import { useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { PackageFix } from '../api/client'
import { ExposureTag } from '../chat/ExposureTag'
import { WorkBar } from '../chat/WorkBar'
import { SeverityBadge } from '../common/SeverityBadge'
import { WhyVulnerable } from '../common/WhyVulnerable'
import { IgnoreForm } from './IgnoreForm'
import { RunbookDetails } from './RunbookDetails'

interface Props {
  server: string
  fix: PackageFix
  /** The vulnerability a link led to, if it is in this package. */
  advisory: string | null
  open: boolean
  onOpen: (open: boolean) => void
  onIgnored: (said: string) => void
  onShell?: (server: string) => void
}

/**
 * One package to fix on a server: hiding it for a while, or its runbook, opened in place. The
 * runbook is the one whose fixed version fixes the most (REM-01). Names are text only (SEC-06).
 */
export function FixItem({ server, fix, advisory, open, onOpen, onIgnored, onShell }: Props) {
  const { t } = useTranslation()
  const [ignoring, setIgnoring] = useState(false)
  const row = useRef<HTMLLIElement>(null)
  const body = useId()
  const { malicious, version, fixed_version, location, advisories } = fix
  const fixable = fix.fixable > 0
  const name = fix.kernel ? `${t('overview.kernel')} (${fix.package})` : fix.package
  useEffect(() => {
    if (advisory) row.current?.scrollIntoView?.({ block: 'start' })
  }, [advisory])
  // The one a link led to comes first, unless it is a record's id and not in the list itself.
  const lead = advisory && advisories.includes(advisory) ? advisory : fix.runbook
  const about = [
    fixable && fixed_version && !malicious ? `${version} → ${fixed_version}` : version,
    t('overview.vulnerabilities', { n: advisories.length }),
    ...(fix.restart === 'reboot' ? [t('overview.reboot')] : []),
    ...(malicious || fixable ? [] : [t('runbook.noFix')]),
  ]
  return (
    <li className="fix-row" ref={row} aria-label={name}>
      <div className="fix-head">
        <SeverityBadge severity={fix.severity} malicious={malicious} />
        <div className="fix-about">
          <h3>{t(malicious ? 'fix.remove' : fixable ? 'fix.update' : 'fix.wait', { name })}</h3>
          <p>
            {about.join(', ')}
            {fix.exposure && (
              <>
                {', '}
                <ExposureTag exposure={fix.exposure} />
              </>
            )}
          </p>
          {location && <p className="result-where">{location}</p>}
        </div>
        <button type="button" className="button button-quiet" aria-expanded={ignoring} aria-label={t('fix.ignoreOf', { name })} onClick={() => setIgnoring(!ignoring)}>
          {t('fix.ignore.open')}
        </button>
        <button
          type="button"
          className="button"
          aria-expanded={open}
          aria-controls={body}
          aria-label={t(fixable || malicious ? 'fix.openOf' : 'fix.readOf', { name })}
          onClick={() => onOpen(!open)}
        >
          {t(open ? 'fix.close' : fixable || malicious ? 'fix.open' : 'fix.read')}
        </button>
      </div>
      {ignoring && (
        <IgnoreForm
          server={server}
          name={name}
          kind="advisory"
          targets={fix.records}
          malicious={malicious}
          onDone={onIgnored}
          onCancel={() => setIgnoring(false)}
        />
      )}
      <div id={body}>
        {open && (
          <div className="fix-body">
            <WorkBar server={server} runbook onShell={onShell} />
            <section aria-labelledby={`${body}-why`}>
              <h3 id={`${body}-why`}>{t('why.title')}</h3>
              <WhyVulnerable ids={[lead, ...advisories.filter((id) => id !== lead)]} />
            </section>
            <RunbookDetails server={server} advisory={advisory ?? fix.runbook} />
          </div>
        )}
      </div>
    </li>
  )
}
