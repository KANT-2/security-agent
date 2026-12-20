import type { ServerReport } from '../api/client'

/** As the server judges a report: vulnerable, else unknown, else ok (CHK-04). */
export function reportStatus(report: ServerReport): string {
  const statuses = new Set(report.check_results.map((result) => result.status))
  if (report.findings.length > 0 || statuses.has('vulnerable')) return 'vulnerable'
  if (report.unknowns.length > 0 || statuses.has('unknown')) return 'unknown'
  return 'ok'
}

export function formatTime(value: string, language: string): string {
  return new Date(value).toLocaleString(language, {
    month: 'numeric',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}
