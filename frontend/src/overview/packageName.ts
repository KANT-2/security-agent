import type { PackageStanding } from '../api/client'
import i18n from '../i18n/i18n'

/** The name of a package over all servers; one of a language says which. */
export function packageName({ package: name, family }: Pick<PackageStanding, 'package' | 'family'>): string {
  if (family) return `${name} (${family})`
  return name === 'kernel' ? i18n.t('overview.kernel') : name
}
