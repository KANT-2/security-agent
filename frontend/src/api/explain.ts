import i18n from '../i18n/i18n'

/** What the server tells of an error, in an answer or in an `error` event. */
export interface ErrorBody {
  /** In English, or the list of wrong fields when the form itself did not fit. */
  detail?: unknown
  /** What happened, for the errors a user can meet. */
  code?: unknown
  /** Why a server could not be reached, as for an unknown result. */
  reason?: unknown
}

/**
 * The page's own sentence for an error of the server (WEB-01), or null when it has none and the
 * server's words are all there is.
 */
export function explain({ detail, code, reason }: ErrorBody): string | null {
  const known = `errors.codes.${String(code)}`
  if (typeof code === 'string' && i18n.exists(known)) return i18n.t(known as 'errors.codes.code_mismatch')
  const why = `unknownReasons.${String(reason)}`
  if (typeof reason === 'string' && i18n.exists(why)) {
    return i18n.t('errors.unreachable', { reason: i18n.t(why as 'unknownReasons.timed out') })
  }
  return Array.isArray(detail) ? i18n.t('errors.form') : null
}
