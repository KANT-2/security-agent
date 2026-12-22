import { useTranslation } from 'react-i18next'
import type { Severity } from '../api/client'

interface Props {
  severity: Severity | null | undefined
  /** What the data rates it, when an administrator lowered it (AGT-04). */
  loweredFrom?: Severity | null
}

/** How severe a vulnerability is, in words. What the data does not rate says so (#39). */
export function SeverityTag({ severity, loweredFrom }: Props) {
  const { t } = useTranslation()
  if (!severity) return <span className="severity">{t('severity.unrated')}</span>
  const name = t(`severity.${severity}`)
  return (
    <span className={`severity severity-${severity}`}>
      {loweredFrom ? t('severity.lowered', { severity: name, from: t(`severity.${loweredFrom}`) }) : name}
    </span>
  )
}
