import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type DraftSummary, getJson, type InUseSummary } from '../api/client'
import { Chips } from '../common/Chips'
import { SearchBox } from '../common/SearchBox'
import { DRAFTS, IN_USE } from './checkLists'
import { DraftList } from './DraftList'
import { InUseList } from './InUseList'

type Part = 'all' | 'drafts' | 'found' | 'clean'

const having = (check: { name: string; advisories: string[] }, words: string) =>
  [check.name, ...check.advisories].some((text) => text.toLowerCase().includes(words))

/**
 * The checks, for administrators (SRV-04): the drafts that wait for a decision, and those in use,
 * to turn off or to apply to more servers. The decisions go through the check API. The model has
 * no part in them, and nothing here goes into a conversation (AGT-04).
 *
 * Only the last decision is told, above the list it was made on: a check can go from one list to
 * the other, and what was said of it before would no longer be true.
 */
export function ChecksPage({ find = '' }: { find?: string }) {
  const { t } = useTranslation()
  const drafts = useQuery({ queryKey: DRAFTS, queryFn: () => getJson<DraftSummary[]>('/api/checks/drafts') })
  const checks = useQuery({ queryKey: IN_USE, queryFn: () => getJson<InUseSummary[]>('/api/checks/in-use') })
  const [asked, setAsked] = useState(find)
  const [part, setPart] = useState<Part>('all')
  const [said, setSaid] = useState<{ list: 'drafts' | 'inUse'; text: string } | null>(null)
  const notice = (list: 'drafts' | 'inUse') => (said?.list === list ? said.text : null)
  const words = asked.trim().toLowerCase()
  const waiting = (drafts.data ?? []).filter((draft) => having(draft, words))
  const used = (checks.data ?? []).filter((check) => having(check, words))
  const found = used.filter((check) => check.found_on.length > 0)
  const clean = used.filter((check) => check.found_on.length === 0)
  const filter = `${part} ${words}`
  return (
    <div className="page">
      <div className="page-head">
        <h1>{t('checks.title')}</h1>
        <p className="page-lead">{t('checks.lead')}</p>
      </div>
      {(drafts.data?.length || checks.data?.length) ? (
        <div className="list-tools">
          <SearchBox label={t('checks.search')} value={asked} onChange={setAsked} />
          <Chips
            label={t('checks.show')}
            value={part}
            onChange={setPart}
            options={[
              { key: 'all', label: t('list.all'), count: waiting.length + used.length },
              { key: 'drafts', label: t('checks.part.drafts'), count: waiting.length },
              { key: 'found', label: t('checks.part.found'), count: found.length },
              { key: 'clean', label: t('checks.part.clean'), count: clean.length },
            ]}
          />
        </div>
      ) : null}
      {(part === 'all' || part === 'drafts') && (
        <DraftList query={drafts} drafts={waiting} filter={filter} notice={notice('drafts')} onDecided={(text) => setSaid({ list: 'drafts', text })} />
      )}
      {part !== 'drafts' && (
        <InUseList
          query={checks}
          checks={part === 'found' ? found : part === 'clean' ? clean : used}
          filter={filter}
          notice={notice('inUse')}
          onDecided={(text) => setSaid({ list: 'inUse', text })}
        />
      )}
    </div>
  )
}
