import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { getJson, type InUseSummary } from '../api/client'
import { IN_USE } from './checkLists'
import { InUseRow } from './InUseRow'
import { Notice } from './Notice'
import { Problem } from '../common/Problem'

interface Props {
  /** What the last decision on this list came to. */
  notice: string | null
  onDecided: (notice: string) => void
}

/** The checks scheduled verdicts use, and on which servers (SRV-04), by name. */
export function InUseList({ notice, onDecided }: Props) {
  const { t } = useTranslation()
  const checks = useQuery({ queryKey: IN_USE, queryFn: () => getJson<InUseSummary[]>('/api/checks/in-use') })
  return (
    <section aria-labelledby="in-use-list">
      <h2 id="in-use-list">{t('inUse.title')}</h2>
      <p className="page-note check-list-lead">{t('inUse.lead')}</p>
      <Notice text={notice} />
      {checks.isPending && <p className="page-note">{t('inUse.loading')}</p>}
      {checks.isError && (
        <Problem title={t('inUse.loadFailed')} error={checks.error} onRetry={() => checks.refetch()} retrying={checks.isFetching} />
      )}
      {checks.isSuccess && checks.data.length === 0 && <p className="page-note">{t('inUse.empty')}</p>}
      {checks.isSuccess && checks.data.length > 0 && (
        <ul className="server-list">
          {checks.data.map((check) => (
            <InUseRow
              key={`${check.name}/${check.version}`}
              check={check}
              others={checks.data.filter((other) => other.name === check.name && other !== check)}
              onDecided={onDecided}
            />
          ))}
        </ul>
      )}
    </section>
  )
}
