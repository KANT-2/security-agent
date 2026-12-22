import { useTranslation } from 'react-i18next'
import type { Exposure } from '../api/client'

/** How many modules or services are named, as the reports of the server do (results/exposure.py). */
const MOST_NAMES = 3

/** Whether the kernel module or service a vulnerability is in runs on the server (#99). */
export function ExposureTag({ exposure }: { exposure: Exposure }) {
  const { t } = useTranslation()
  const { kind, names } = exposure
  const shown = names.slice(0, MOST_NAMES).join(', ')
  const all = names.length > MOST_NAMES ? t('exposure.more', { names: shown, n: names.length - MOST_NAMES }) : shown
  return <span className="severity">{t(`exposure.${kind}`, { names: all })}</span>
}
