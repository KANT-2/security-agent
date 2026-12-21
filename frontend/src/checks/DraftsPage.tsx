import { useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type DraftSummary, getJson } from '../api/client'
import { DraftRow } from './DraftRow'
import { DRAFTS } from './draftsKey'

/**
 * The checks the model wrote that wait for an administrator's decision, newest first (SRV-04):
 * those asked for in a conversation and those written for new vulnerabilities on their own
 * (AGT-05). Reading one, trying it on a server and applying it are as in a conversation, on the
 * same card. The model has no part in it: nothing here goes into a conversation (AGT-04).
 */
export function DraftsPage() {
  const { t } = useTranslation()
  const drafts = useQuery({ queryKey: DRAFTS, queryFn: () => getJson<DraftSummary[]>('/api/checks/drafts') })
  // What the last decision came to. It is said here, above the list, because the draft leaves the
  // list with it, and the focus comes here from the button that left.
  const [notice, setNotice] = useState<string | null>(null)
  const said = useRef<HTMLParagraphElement>(null)
  useEffect(() => {
    if (notice) said.current?.focus()
  }, [notice])

  return (
    <div className="page">
      <h1>{t('drafts.title')}</h1>
      <p className="page-lead">{t('drafts.lead')}</p>
      <section aria-labelledby="draft-list">
        <h2 id="draft-list">{t('drafts.listTitle')}</h2>
        {/* Always there, so what is put in it is read out. */}
        <p ref={said} role="status" tabIndex={-1} className="ask-outcome ask-outcome-applied classification-notice">
          {notice}
        </p>
        {drafts.isPending && <p className="page-note">{t('drafts.loading')}</p>}
        {drafts.isError && (
          <p role="alert" className="page-error">
            {t('drafts.loadFailed', { reason: drafts.error.message })}
          </p>
        )}
        {drafts.isSuccess && drafts.data.length === 0 && <p className="page-note">{t('drafts.empty')}</p>}
        {drafts.isSuccess && drafts.data.length > 0 && (
          <ul className="server-list">
            {drafts.data.map((draft) => (
              <DraftRow key={`${draft.name}/${draft.version}`} draft={draft} onDecided={setNotice} />
            ))}
          </ul>
        )}
      </section>
    </div>
  )
}
