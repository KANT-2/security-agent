import { useQuery } from '@tanstack/react-query'
import { ChevronRight, CircleCheck, ListChecks } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type ClassificationSummary, getJson } from '../api/client'
import type { Notice } from './ClassificationControls'
import { ClassificationRow } from './ClassificationRow'
import { TRIAGES } from './labels'
import { Empty } from '../common/Empty'
import { Problem } from '../common/Problem'

/** How many vulnerabilities are listed before there is a box to look for one. */
const SEARCHED = 10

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
  const [asked, setAsked] = useState('')
  const words = asked.trim().toLowerCase()
  const shown = (rows.data ?? []).filter((row) => [row.advisory_id, ...(row.servers ?? [])].some((text) => text.toLowerCase().includes(words)))
  const said = useRef<HTMLParagraphElement>(null)
  useEffect(() => {
    if (notice?.focus) said.current?.focus()
  }, [notice])

  return (
    <div className="page">
      <div className="page-head">
        <h1>{t('classifications.title')}</h1>
        <p className="page-lead">{t('classifications.lead')}</p>
        {/* Read once; the list is what the page is opened for. */}
        <details className="server-key">
          <summary>
            <ChevronRight size={15} className="ask-chevron" aria-hidden="true" />
            {t('classifications.answersTitle')}
          </summary>
          <dl className="classification-legend">
            {TRIAGES.map((triage) => (
              <div key={triage}>
                <dt>{t(`classifications.triage.${triage}`)}</dt>
                <dd>{t(`classifications.triageMeanings.${triage}`)}</dd>
              </div>
            ))}
          </dl>
          <p className="page-note">{t('classifications.rules')}</p>
          <p className="page-note">{t('classifications.order')}</p>
        </details>
      </div>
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
          <Problem title={t('classifications.loadFailed')} error={rows.error} onRetry={() => rows.refetch()} retrying={rows.isFetching} />
        )}
        {rows.isSuccess && rows.data.length === 0 && (
          <Empty icon={ListChecks} title={t('classifications.empty')}>
            {t('classifications.emptyNext')}
          </Empty>
        )}
        {rows.isSuccess && rows.data.length > 0 && (
          <>
            {rows.data.length > SEARCHED && (
              <input
                type="search"
                className="runbook-search"
                aria-label={t('classifications.search')}
                placeholder={t('classifications.search')}
                value={asked}
                onChange={(event) => setAsked(event.target.value)}
              />
            )}
            {shown.length === 0 && <p className="page-note">{t('list.noMatch')}</p>}
            {/* In the order the API gives. */}
            <ul className="server-list">
              {shown.map((row) => (
                <ClassificationRow key={row.advisory_id} row={row} onNotice={setNotice} />
              ))}
            </ul>
          </>
        )}
      </section>
    </div>
  )
}
