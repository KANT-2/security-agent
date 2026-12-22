import i18n from '../i18n/i18n'

/**
 * What stopped a scan, in words. The server tells only the type of the error, as its message may
 * hold an address or a secret. A type without words here is named, so it can be looked into.
 */
export function failureWords(type: string | null | undefined): string {
  const known = `failures.${type}`
  if (type && i18n.exists(known)) return i18n.t(known as 'failures.DatabaseError')
  return i18n.t('failures.other', { type: type ?? '?' })
}
