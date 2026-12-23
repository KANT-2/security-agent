import { useQuery } from '@tanstack/react-query'
import { ListChecks } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getJson, type OpenResultSummary } from '../api/client'
import { Notice } from '../checks/Notice'
import { OpenResultRow } from './OpenResultRow'
import { OPEN_RESULTS } from './suppressionLists'
import { Empty } from '../common/Empty'
import { Problem } from '../common/Problem'

/** How many results are shown at first, and added by the button: a server can have hundreds. */
export const RESULT_PAGE = 50

interface Props {
  /** What the last decision on this list came to. */
  notice: string | null
  onDecided: (notice: string) => void
}

/** Whether the words are in the result's id or name, or in one of its packages or servers. */
function matches(result: OpenResultSummary, words: string): boolean {
  return [result.target, ...result.packages, ...result.servers].some((text) => text.toLowerCase().includes(words))
}

/** What scheduled scans found that is still there, to hide on some servers (AGT-04). */
export function OpenResultList({ notice, onDecided }: Props) {
  const { t } = useTranslation()
  const [search, setSearch] = useState('')
  const [limit, setLimit] = useState(RESULT_PAGE)
  const results = useQuery({ queryKey: OPEN_RESULTS, queryFn: () => getJson<OpenResultSummary[]>('/api/suppressions/open-results') })
  const words = search.trim().toLowerCase()
  const found = results.data?.filter((each) => matches(each, words)) ?? []
  return (
    <section aria-labelledby="open-result-list">
      <h2 id="open-result-list">{t('suppressions.open.title')}</h2>
      <p className="page-note check-list-lead">{t('suppressions.open.lead')}</p>
      <Notice text={notice} />
      {results.isPending && <p className="page-note">{t('suppressions.loading')}</p>}
      {results.isError && (
        <Problem title={t('suppressions.open.loadFailed')} error={results.error} onRetry={() => results.refetch()} retrying={results.isFetching} />
      )}
      {results.isSuccess && results.data.length === 0 && (
        <Empty icon={ListChecks} title={t('suppressions.open.empty')}>
          {t('suppressions.open.emptyNext')}
        </Empty>
      )}
      {results.isSuccess && results.data.length > 0 && (
        <>
          <div className="field suppression-search">
            <label htmlFor="open-result-search">{t('suppressions.open.search')}</label>
            <input
              id="open-result-search"
              type="search"
              autoComplete="off"
              value={search}
              onChange={(event) => {
                setSearch(event.target.value)
                setLimit(RESULT_PAGE)
              }}
            />
            <p role="status" className="field-hint">
              {t('suppressions.open.count', { shown: Math.min(limit, found.length), total: found.length })}
            </p>
          </div>
          <ul className="server-list">
            {found.slice(0, limit).map((each) => (
              <OpenResultRow key={`${each.kind}/${each.target}`} result={each} onDecided={onDecided} />
            ))}
          </ul>
          {found.length > limit && (
            <button type="button" className="button suppression-more" onClick={() => setLimit(limit + RESULT_PAGE)}>
              {t('suppressions.open.more')}
            </button>
          )}
        </>
      )}
    </section>
  )
}
