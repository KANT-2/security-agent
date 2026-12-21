import type { TFunction } from 'i18next'

/** How many of each verdict there are in words, in the order the verdicts are listed. */
export function tally(counts: Record<string, number>, t: TFunction): string {
  const labels: Record<string, string> = t('verdict', { returnObjects: true })
  return Object.keys(labels)
    .filter((status) => counts[status] > 0)
    .map((status) => t('activation.tally', { label: labels[status], count: counts[status] }))
    .join(', ')
}

/** The number of times each verdict is in the list. */
export function countOf(verdicts: string[]): Record<string, number> {
  const counts: Record<string, number> = {}
  for (const verdict of verdicts) counts[verdict] = (counts[verdict] ?? 0) + 1
  return counts
}
