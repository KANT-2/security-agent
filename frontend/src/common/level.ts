import type { Severity } from '../api/client'

/** How a list is narrowed down by severity: what is malicious counts as high. */
export type Level = 'high' | 'medium' | 'low' | 'unrated'
export const LEVELS: readonly Level[] = ['high', 'medium', 'low', 'unrated']

interface Rated {
  malicious?: boolean
  severity: Severity | null
}

export function levelOf({ malicious = false, severity }: Rated): Level {
  if (malicious || severity === 'critical' || severity === 'high') return 'high'
  return severity ?? 'unrated'
}
