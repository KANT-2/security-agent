import type { ServerReport } from '../api/client'

type Suppressed = ServerReport['suppressed'][number]

export interface SuppressedGroup {
  suppressed: Suppressed
  findings: ServerReport['findings']
  checks: ServerReport['check_results']
}

/**
 * The report without what an administrator suppressed, and that apart (AGT-04). It covers the
 * findings of an advisory or the vulnerable verdict of a check, as the server tells them apart
 * (results/suppressed_result.py). Take the server's verdict from the whole report: hiding a result
 * does not change it.
 */
export function splitSuppressed(report: ServerReport): { shown: ServerReport; groups: SuppressedGroup[] } {
  const groups = report.suppressed
    .map((each) => ({
      suppressed: each,
      findings: report.findings.filter((finding) => each.kind === 'advisory' && finding.advisory_id === each.target),
      checks: report.check_results.filter(
        (result) => each.kind === 'check' && result.check === each.target && result.status === 'vulnerable',
      ),
    }))
    .filter((group) => group.findings.length + group.checks.length > 0)
  const hidden = new Set<unknown>(groups.flatMap((group) => [...group.findings, ...group.checks]))
  const shown = {
    ...report,
    findings: report.findings.filter((finding) => !hidden.has(finding)),
    check_results: report.check_results.filter((result) => !hidden.has(result)),
  }
  return { shown, groups }
}
