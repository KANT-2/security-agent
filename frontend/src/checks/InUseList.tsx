import type { UseQueryResult } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import type { InUseSummary } from '../api/client'
import { CHECK_PAGE } from './checkLists'
import { InUseRow } from './InUseRow'
import { Notice } from './Notice'
import { Pager } from '../common/Pager'
import { usePaged } from '../common/usePaged'
import { Problem } from '../common/Problem'

interface Props {
  /** How reading the list went. */
  query: UseQueryResult<InUseSummary[]>
  /** Those of it to show. */
  checks: InUseSummary[]
  /** What they were picked by. */
  filter: string
  /** What the last decision on this list came to. */
  notice: string | null
  onDecided: (notice: string) => void
}

/** The checks scheduled verdicts use, and on which servers (SRV-04), by name. */
export function InUseList({ query, checks, filter, notice, onDecided }: Props) {
  const { t } = useTranslation()
  const { shown, pager } = usePaged(checks, CHECK_PAGE, filter)
  return (
    <section aria-labelledby="in-use-list">
      <h2 id="in-use-list">{t('inUse.title')}</h2>
      <p className="page-note check-list-lead">{t('inUse.lead')}</p>
      <Notice text={notice} />
      {query.isPending && <p className="page-note">{t('inUse.loading')}</p>}
      {query.isError && (
        <Problem title={t('inUse.loadFailed')} error={query.error} onRetry={() => query.refetch()} retrying={query.isFetching} />
      )}
      {query.isSuccess && checks.length === 0 && <p className="page-note">{t(query.data.length ? 'list.noMatch' : 'inUse.empty')}</p>}
      {shown.length > 0 && (
        <ul className="server-list">
          {shown.map((check) => (
            <InUseRow
              key={`${check.name}/${check.version}`}
              check={check}
              others={(query.data ?? []).filter((other) => other.name === check.name && other !== check)}
              onDecided={onDecided}
            />
          ))}
        </ul>
      )}
      <Pager {...pager} />
    </section>
  )
}
