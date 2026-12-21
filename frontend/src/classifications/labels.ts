import type { TFunction } from 'i18next'
import type { ClassificationSummary, Triage } from '../api/client'

/** The three answers, in the order of the design (event-classification.md). */
export const TRIAGES: readonly Triage[] = ['matching_is_enough', 'check_needed', 'no_further_check']

const CATEGORIES = ['new', 'kev', 'malicious'] as const

type Category = (typeof CATEGORIES)[number]

function isCategory(category: string): category is Category {
  return (CATEGORIES as readonly string[]).includes(category)
}

/** The list of a vulnerability's event in words; none when no kept event holds it. */
export function categoryLabel(category: string | null | undefined, t: TFunction): string {
  if (category == null) return t('classifications.categories.none')
  return isCategory(category) ? t(`classifications.categories.${category}`) : category
}

/**
 * Code answers malicious package records with "matching is enough": an administrator neither sets
 * their answer nor has them asked again, and the API refuses both (12/18 decision 16, AGT-05).
 */
export function answeredByCode(row: ClassificationSummary): boolean {
  return row.status === 'by_code' || row.advisory_id.startsWith('MAL-')
}
