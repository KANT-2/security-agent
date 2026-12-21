import type { TFunction } from 'i18next'
import { ApiError } from '../api/client'

const REFUSALS = {
  wrong: 'auth.refused.wrong',
  locked: 'auth.refused.locked',
  pending: 'auth.refused.pending',
  disabled: 'auth.refused.disabled',
} as const

/**
 * What to tell the user of a failed request. A refused sign-in is told in the page's words by
 * its outcome, the same whatever part was wrong. Anything else is told by the page's sentence for
 * it, or with the server's reason when there is none.
 */
export function refusal(error: unknown, t: TFunction): string {
  if (error instanceof ApiError && error.outcome && error.outcome in REFUSALS) {
    return t(REFUSALS[error.outcome as keyof typeof REFUSALS])
  }
  if (error instanceof ApiError && error.explained) return error.message
  return t('auth.failed', { reason: error instanceof Error ? error.message : String(error) })
}
