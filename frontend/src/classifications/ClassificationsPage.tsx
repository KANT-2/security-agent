import { useQuery } from '@tanstack/react-query'
import { CircleCheck } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type ClassificationSummary, getJson } from '../api/client'
import type { Notice } from './ClassificationControls'
import { ClassificationRow } from './ClassificationRow'
import { TRIAGES } from './labels'

/**
 * How new vulnerabilities were classified, for administrators (AGT-05): each one's category, the
 * servers it was found on, where it stands and the answer that stands. Setting an answer and
 * having one asked again are the administrator's decisions, saved through the classifications
 * API; the model never makes them (SRV-04, AGT-04). The list holds only what code made: what a
 * model wrote is shown in a row's details, as text from outside (SEC-06).
 */
export function ClassificationsPage() {
  const { t } = useTranslation()
  const rows = useQuery({
    queryKey: ['classifications'],
    queryFn: () => getJson<ClassificationSummary[]>('/api/classifications'),
  })
  // What the last decision came to. It is said here, above the list, because asking again can
  // take a row off the list: a row listed only for the administrator's answer leaves with it.
  const [notice, setNotice] = useState<Notice>(null)
  const said = useRef<HTMLParagraphElement>(null)
  useEffect(() => {
    if (notice?.focus) said.current?.focus()
  }, [notice])

  return (
    <div className="page">
      <div className="page-head">
        <h1>{t('classifications.title')}</h1>
        <p className="page-lead">{t('classifications.lead')}</p>
      </div>
      <section aria-labelledby="classification-answers">
        <h2 id="classification-answers">{t('classifications.answersTitle')}</h2>
        <dl className="classification-legend">
          {TRIAGES.map((triage) => (
            <div key={triage}>
              <dt>{t(`classifications.triage.${triage}`)}</dt>
              <dd>{t(`classifications.triageMeanings.${triage}`)}</dd>
            </div>
          ))}
        </dl>
      </section>
      <section aria-labelledby="classification-list">
        <h2 id="classification-list">{t('classifications.listTitle')}</h2>
        {/* Always there, so what is put in it is read out. */}
        <p ref={said} role="status" tabIndex={-1} className="ask-outcome ask-outcome-applied classification-notice">
          {notice && (
            <>
              <CircleCheck size={16} aria-hidden="true" />
              <span>{notice.text}</span>
            </>
          )}
        </p>
        {rows.isPending && <p className="page-note">{t('classifications.loading')}</p>}
        {rows.isError && (
          <p role="alert" className="page-error">
            {t('classifications.loadFailed', { reason: rows.error.message })}
          </p>
        )}
        {rows.isSuccess && rows.data.length === 0 && <p className="page-note">{t('classifications.empty')}</p>}
        {rows.isSuccess && rows.data.length > 0 && (
          <>
            <p className="page-note classification-order">{t('classifications.order')}</p>
            {/* In the order the API gives. */}
            <ul className="server-list">
              {rows.data.map((row) => (
                <ClassificationRow key={row.advisory_id} row={row} onNotice={setNotice} />
              ))}
            </ul>
          </>
        )}
      </section>
    </div>
  )
}
