/** Where the page keeps its lists. Deciding on a result or ending a decision changes them all. */
export const SUPPRESSION_LISTS = ['suppressions']
export const IN_FORCE = [...SUPPRESSION_LISTS, 'in-force']
export const LOWERED = [...SUPPRESSION_LISTS, 'lowered']
export const OPEN_RESULTS = [...SUPPRESSION_LISTS, 'open-results']

/** How many decisions a page of a list has. */
export const DECISION_PAGE = 10

/** The longest a result can be hidden, as the server limits it (AGT-04). */
export const MAX_DAYS = 90

const DAY = 24 * 60 * 60 * 1000

/** The time `days` from now, as suppressions end. */
export function daysFromNow(days: number): Date {
  return new Date(Date.now() + days * DAY)
}

/** A date with its year: a suppression can end in the next one. */
export function formatDate(value: string | Date, language: string): string {
  return new Date(value).toLocaleString(language, { dateStyle: 'long', timeStyle: 'short' })
}
