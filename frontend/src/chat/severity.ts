import type { Severity } from '../api/client'

/** Least severe first, as Severity in results/severity.py. */
const SEVERITIES: readonly Severity[] = ['low', 'medium', 'high', 'critical']

/** Where a severity goes in a list, as severity_rank: what is not rated goes after high. */
export function severityRank(severity: Severity | null | undefined): number {
  if (!severity) return 2
  return { critical: 0, high: 1, medium: 3, low: 4 }[severity]
}

/** The severities one can be lowered to, the nearest first. */
export function lowerThan(severity: Severity): Severity[] {
  return SEVERITIES.slice(0, SEVERITIES.indexOf(severity)).reverse()
}
