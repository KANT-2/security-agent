import { useTranslation } from 'react-i18next'
import { formatDate } from '../suppressions/suppressionLists'
import type { SuppressedGroup } from './suppressedResults'

/**
 * One result an administrator suppressed: what it is, until when, by whom and why (AGT-04). The
 * names and the reason are given as text, never as markup (SEC-06).
 */
export function SuppressedItem({ group }: { group: SuppressedGroup }) {
  const { t, i18n } = useTranslation()
  const { suppressed, findings, checks } = group
  const malicious = findings.some((finding) => finding.malicious)
  const covered = [
    ...findings.map((f) => `${f.ecosystem}/${f.package} ${f.version}${f.location ? ` ${f.location}` : ''}`),
    ...checks.map((c) => `${c.check}@${c.version}${c.detail ? ` (${c.detail})` : ''}`),
  ]
  return (
    <li>
      <code>{suppressed.target}</code> {t(`suppressions.kind.${malicious ? 'malicious' : suppressed.kind}`)} ·{' '}
      {[...new Set(covered)].join(', ')}
      <span className="result-suppressed">
        {t('result.suppressedUntil', {
          until: formatDate(suppressed.until, i18n.language),
          login: suppressed.suppressed_by,
        })}
      </span>
      <span className="result-suppressed">{t('result.suppressedReason', { reason: suppressed.reason })}</span>
    </li>
  )
}
