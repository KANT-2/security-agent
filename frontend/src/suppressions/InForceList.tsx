import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { getJson, type SuppressionSummary } from '../api/client'
import { Notice } from '../checks/Notice'
import { InForceRow } from './InForceRow'
import { IN_FORCE } from './suppressionLists'

interface Props {
  /** What the last decision on this list came to. */
  notice: string | null
  onDecided: (notice: string) => void
}

/** What is hidden from the alerts now, newest first (AGT-04). */
export function InForceList({ notice, onDecided }: Props) {
  const { t } = useTranslation()
  const hidden = useQuery({ queryKey: IN_FORCE, queryFn: () => getJson<SuppressionSummary[]>('/api/suppressions') })
  return (
    <section aria-labelledby="suppressed-list">
      <h2 id="suppressed-list">{t('suppressions.inForce.title')}</h2>
      <p className="page-note check-list-lead">{t('suppressions.inForce.lead')}</p>
      <Notice text={notice} />
      {hidden.isPending && <p className="page-note">{t('suppressions.loading')}</p>}
      {hidden.isError && (
        <p role="alert" className="page-error">
          {t('suppressions.inForce.loadFailed', { reason: hidden.error.message })}
        </p>
      )}
      {hidden.isSuccess && hidden.data.length === 0 && <p className="page-note">{t('suppressions.inForce.empty')}</p>}
      {hidden.isSuccess && hidden.data.length > 0 && (
        <ul className="server-list">
          {hidden.data.map((each) => (
            <InForceRow key={each.id} suppression={each} onDecided={onDecided} />
          ))}
        </ul>
      )}
    </section>
  )
}
