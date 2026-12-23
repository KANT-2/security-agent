import { useQuery } from '@tanstack/react-query'
import { BellOff } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getJson, type ServerSummary, type SuppressionSummary } from '../api/client'
import { Notice } from '../checks/Notice'
import { InForceRow } from './InForceRow'
import { decisions } from './decisions'
import { daysFromNow, DECISION_PAGE, IN_FORCE } from './suppressionLists'
import { Chips } from '../common/Chips'
import { Pager } from '../common/Pager'
import { SearchBox } from '../common/SearchBox'
import { usePaged } from '../common/usePaged'
import { Empty } from '../common/Empty'
import { Problem } from '../common/Problem'

/** How many days ahead a decision is told to end soon. */
const SOON = 7

type Part = 'all' | 'soon' | 'everywhere'

interface Props {
  /** What the last decision on this list came to. */
  notice: string | null
  onDecided: (notice: string) => void
}

/** What is hidden from the alerts now, by decision, the one that ends soonest first (AGT-04). */
export function InForceList({ notice, onDecided }: Props) {
  const { t } = useTranslation()
  const hidden = useQuery({ queryKey: IN_FORCE, queryFn: () => getJson<SuppressionSummary[]>('/api/suppressions') })
  const { data: servers } = useQuery({ queryKey: ['servers'], queryFn: () => getJson<ServerSummary[]>('/api/servers') })
  const [asked, setAsked] = useState('')
  const [part, setPart] = useState<Part>('all')
  const words = asked.trim().toLowerCase()
  const named = decisions(hidden.data ?? []).filter(({ first, rows }) =>
    [first.reason, first.created_by, ...first.servers, ...rows.map((row) => row.target)].some((text) => text.toLowerCase().includes(words)),
  )
  const parts = {
    all: named,
    soon: named.filter(({ first }) => Date.parse(first.expires_at) <= daysFromNow(SOON).getTime()),
    everywhere: named.filter(({ first }) => servers && servers.length > 1 && servers.every(({ name }) => first.servers.includes(name))),
  }
  const { shown, pager } = usePaged(parts[part], DECISION_PAGE, `${part} ${words}`)
  return (
    <section aria-labelledby="suppressed-list">
      <h2 id="suppressed-list">{t('suppressions.inForce.title')}</h2>
      <p className="page-note check-list-lead">{t('suppressions.inForce.lead')}</p>
      <Notice text={notice} />
      {hidden.isPending && <p className="page-note">{t('suppressions.loading')}</p>}
      {hidden.isError && (
        <Problem title={t('suppressions.inForce.loadFailed')} error={hidden.error} onRetry={() => hidden.refetch()} retrying={hidden.isFetching} />
      )}
      {hidden.isSuccess && hidden.data.length === 0 && (
        <Empty icon={BellOff} title={t('suppressions.inForce.empty')}>
          {t('suppressions.inForce.emptyNext')}
        </Empty>
      )}
      {hidden.isSuccess && hidden.data.length > 0 && (
        <>
          <div className="list-tools">
            <SearchBox label={t('suppressions.inForce.search')} value={asked} onChange={setAsked} />
            <Chips
              label={t('suppressions.inForce.show')}
              value={part}
              onChange={setPart}
              options={[
                { key: 'all', label: t('list.all'), count: parts.all.length },
                { key: 'soon', label: t('suppressions.inForce.soon', { n: SOON }), count: parts.soon.length },
                { key: 'everywhere', label: t('suppressions.inForce.everywhere'), count: parts.everywhere.length },
              ]}
            />
          </div>
          {shown.length === 0 && <p className="page-note">{t('list.noMatch')}</p>}
          <ul className="server-list">
            {shown.map((each) => (
              <InForceRow key={each.key} decision={each} onDecided={onDecided} />
            ))}
          </ul>
          <Pager {...pager} />
        </>
      )}
    </section>
  )
}
