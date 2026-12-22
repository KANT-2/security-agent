import i18n from '../i18n/i18n'

/** The first names of a list, and how many more there are: a check can be on hundreds of servers. */
export function someNames(names: string[], most = 3): string {
  const first = names.slice(0, most).join(', ')
  return names.length > most ? i18n.t('list.more', { names: first, n: names.length - most }) : first
}
