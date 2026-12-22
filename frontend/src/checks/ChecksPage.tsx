import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { DraftList } from './DraftList'
import { InUseList } from './InUseList'

/**
 * The checks, for administrators (SRV-04): the drafts that wait for a decision, and those in use,
 * to turn off or to apply to more servers. The decisions go through the check API. The model has
 * no part in them, and nothing here goes into a conversation (AGT-04).
 *
 * Only the last decision is told, above the list it was made on: a check can go from one list to
 * the other, and what was said of it before would no longer be true.
 */
export function ChecksPage() {
  const { t } = useTranslation()
  const [said, setSaid] = useState<{ list: 'drafts' | 'inUse'; text: string } | null>(null)
  const notice = (list: 'drafts' | 'inUse') => (said?.list === list ? said.text : null)
  return (
    <div className="page">
      <div className="page-head">
        <h1>{t('checks.title')}</h1>
        <p className="page-lead">{t('checks.lead')}</p>
      </div>
      <DraftList notice={notice('drafts')} onDecided={(text) => setSaid({ list: 'drafts', text })} />
      <InUseList notice={notice('inUse')} onDecided={(text) => setSaid({ list: 'inUse', text })} />
    </div>
  )
}
