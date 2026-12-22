import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { getJson, type LoweringSummary } from '../api/client'
import { Notice } from '../checks/Notice'
import { InForceRow } from './InForceRow'
import { LOWERED } from './suppressionLists'
import { Problem } from '../common/Problem'

interface Props {
  /** What the last decision on this list came to. */
  notice: string | null
  onDecided: (notice: string) => void
}

/** The severities lowered now, newest first (AGT-04, #39). Nothing is shown when there are none. */
export function LoweredList({ notice, onDecided }: Props) {
  const { t } = useTranslation()
  const lowered = useQuery({ queryKey: LOWERED, queryFn: () => getJson<LoweringSummary[]>('/api/suppressions/lowered') })
  if (!notice && !lowered.isError && !lowered.data?.length) return null
  return (
    <section aria-labelledby="lowered-list">
      <h2 id="lowered-list">{t('suppressions.lowered.title')}</h2>
      <p className="page-note check-list-lead">{t('suppressions.lowered.lead')}</p>
      <Notice text={notice} />
      {lowered.isError && (
        <Problem title={t('suppressions.lowered.loadFailed')} error={lowered.error} onRetry={() => lowered.refetch()} retrying={lowered.isFetching} />
      )}
      {lowered.data && lowered.data.length > 0 && (
        <ul className="server-list">
          {lowered.data.map((each) => (
            <InForceRow key={each.id} suppression={each} onDecided={onDecided} />
          ))}
        </ul>
      )}
    </section>
  )
}
