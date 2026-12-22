import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { type DraftSummary, getJson } from '../api/client'
import { DRAFTS } from './checkLists'
import { DraftRow } from './DraftRow'
import { Notice } from './Notice'
import { Problem } from '../common/Problem'

interface Props {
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
export function DraftList({ notice, onDecided }: Props) {
  const { t } = useTranslation()
  const drafts = useQuery({ queryKey: DRAFTS, queryFn: () => getJson<DraftSummary[]>('/api/checks/drafts') })
  return (
    <section aria-labelledby="draft-list">
      <h2 id="draft-list">{t('drafts.title')}</h2>
      <p className="page-note check-list-lead">{t('drafts.lead')}</p>
      <Notice text={notice} />
      {drafts.isPending && <p className="page-note">{t('drafts.loading')}</p>}
      {drafts.isError && (
        <Problem title={t('drafts.loadFailed')} error={drafts.error} onRetry={() => drafts.refetch()} retrying={drafts.isFetching} />
      )}
      {drafts.isSuccess && drafts.data.length === 0 && <p className="page-note">{t('drafts.empty')}</p>}
      {drafts.isSuccess && drafts.data.length > 0 && (
        <ul className="server-list">
          {drafts.data.map((draft) => (
            <DraftRow key={`${draft.name}/${draft.version}`} draft={draft} onDecided={onDecided} />
          ))}
        </ul>
      )}
    </section>
  )
}
