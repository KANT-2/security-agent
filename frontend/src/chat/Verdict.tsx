import { useTranslation } from 'react-i18next'

/** A judgement, in words and colour (CHK-04: unknown is never shown as ok). */
export function Verdict({ status }: { status: string }) {
  const { t } = useTranslation()
  const labels: Record<string, string> = t('verdict', { returnObjects: true })
  return <span className={`verdict verdict-${status}`}>{labels[status] ?? status}</span>
}
