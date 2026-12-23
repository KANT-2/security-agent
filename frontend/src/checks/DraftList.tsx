import type { UseQueryResult } from '@tanstack/react-query'
import { FileCheck } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { DraftSummary } from '../api/client'
import { CHECK_PAGE } from './checkLists'
import { DraftRow } from './DraftRow'
import { Notice } from './Notice'
import { Pager } from '../common/Pager'
import { usePaged } from '../common/usePaged'
import { Empty } from '../common/Empty'
import { Problem } from '../common/Problem'

interface Props {
  /** How reading the list went. */
  query: UseQueryResult<DraftSummary[]>
  /** Those of it to show. */
  drafts: DraftSummary[]
  /** What they were picked by. */
  filter: string
  /** What the last decision on this list came to. */
  notice: string | null
  onDecided: (notice: string) => void
}

/**
 * The checks the model wrote that wait for an administrator's decision, newest first (SRV-04):
 * those asked for in a conversation and those written for new vulnerabilities on their own
 * (AGT-05). Reading one, trying it on a server and applying it are as in a conversation, on the
 * same card.
 */
export function DraftList({ query, drafts, filter, notice, onDecided }: Props) {
  const { t } = useTranslation()
  const { shown, pager } = usePaged(drafts, CHECK_PAGE, filter)
  return (
    <section aria-labelledby="draft-list">
      <h2 id="draft-list">{t('drafts.title')}</h2>
      <p className="page-note check-list-lead">{t('drafts.lead')}</p>
      <Notice text={notice} />
      {query.isPending && <p className="page-note">{t('drafts.loading')}</p>}
      {query.isError && (
        <Problem title={t('drafts.loadFailed')} error={query.error} onRetry={() => query.refetch()} retrying={query.isFetching} />
      )}
      {query.isSuccess && query.data.length === 0 && (
        <Empty icon={FileCheck} title={t('drafts.empty')}>
          {t('drafts.emptyNext')}
        </Empty>
      )}
      {query.isSuccess && query.data.length > 0 && drafts.length === 0 && <p className="page-note">{t('list.noMatch')}</p>}
      {shown.length > 0 && (
        <ul className="server-list">
          {shown.map((draft) => (
            <DraftRow key={`${draft.name}/${draft.version}`} draft={draft} onDecided={onDecided} />
          ))}
        </ul>
      )}
      <Pager {...pager} />
    </section>
  )
}
