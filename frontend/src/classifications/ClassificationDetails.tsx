import { useQuery } from '@tanstack/react-query'
import { ChevronRight, History, UserRoundCheck } from 'lucide-react'
import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type AttemptSummary, type ClassificationDetail, type ClassificationSummary, getJson } from '../api/client'
import { formatTime } from '../chat/resultText'
import { ClassificationControls, type Notice } from './ClassificationControls'
import { Problem } from '../common/Problem'
import { WhyVulnerable } from '../common/WhyVulnerable'

/**
 * The details of one vulnerability, fetched only when opened: the answer an administrator set and
 * every attempt since it was last asked again, oldest first. The decision controls are here too.
 */
export function ClassificationDetails({ row, onNotice }: { row: ClassificationSummary; onNotice: (notice: Notice) => void }) {
  const { t, i18n } = useTranslation()
  const [open, setOpen] = useState(false)
  const id = row.advisory_id
  const detail = useQuery({
    queryKey: ['classifications', id],
    queryFn: () => getJson<ClassificationDetail>(`/api/classifications/${encodeURIComponent(id)}`),
    enabled: open,
  })
  const decisionTitle = useId()
  const attemptsTitle = useId()
  const whyTitle = useId()

  const decision = detail.data?.decision
  const attempts = detail.data?.attempts ?? []
  const outside = attempts.some((attempt) => attempt.reason || attempt.returned_text || attempt.refusal_reason)
  return (
    <details className="server-key classification-details" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>
        <ChevronRight size={15} className="ask-chevron" aria-hidden="true" />
        {t('classifications.details')}
      </summary>
      <div className="classification-panel">
        {open && (
          <section aria-labelledby={whyTitle}>
            <h3 id={whyTitle} className="classification-subtitle">
              {t('why.title')}
            </h3>
            <WhyVulnerable ids={[id]} />
          </section>
        )}
        {detail.isSuccess ? (
          <>
            {decision && (
              <section aria-labelledby={decisionTitle}>
                <h3 id={decisionTitle} className="classification-subtitle">
                  <UserRoundCheck size={15} aria-hidden="true" />
                  {t('classifications.decisionTitle')}
                </h3>
                <dl className="classification-facts">
                  <div>
                    <dt>{t('classifications.answer')}</dt>
                    <dd>{t(`classifications.triage.${decision.triage}`)}</dd>
                  </div>
                  <div>
                    <dt>{t('classifications.decidedBy')}</dt>
                    <dd>{decision.decided_by}</dd>
                  </div>
                  <div>
                    <dt>{t('classifications.decidedAt')}</dt>
                    <dd>{formatTime(decision.at, i18n.language)}</dd>
                  </div>
                </dl>
              </section>
            )}
            <section aria-labelledby={attemptsTitle}>
              <h3 id={attemptsTitle} className="classification-subtitle">
                <History size={15} aria-hidden="true" />
                {t('classifications.attemptsTitle')}
              </h3>
              {attempts.length === 0 ? (
                <p className="server-key-lead">{t('classifications.noAttempts')}</p>
              ) : (
                <>
                  {outside && <p className="server-key-lead">{t('classifications.outsideNote')}</p>}
                  <ol className="classification-attempts">
                    {attempts.map((attempt, index) => (
                      <Attempt key={index} attempt={attempt} />
                    ))}
                  </ol>
                </>
              )}
            </section>
          </>
        ) : detail.isError ? (
          <Problem title={t('classifications.detailFailed')} error={detail.error} onRetry={() => detail.refetch()} retrying={detail.isFetching} />
        ) : (
          <p className="server-key-lead">{t('classifications.detailLoading')}</p>
        )}
        <ClassificationControls row={row} onNotice={onNotice} />
      </div>
    </details>
  )
}

/** One attempt to classify: what code knows of it, then what a model or provider wrote. */
function Attempt({ attempt }: { attempt: AttemptSummary }) {
  const { t, i18n } = useTranslation()
  const head = [
    formatTime(attempt.at, i18n.language),
    t(`classifications.kinds.${attempt.kind}`),
    attempt.triage ? t(`classifications.triage.${attempt.triage}`) : null,
    attempt.current ? t('classifications.current') : t('classifications.earlier'),
  ]
  return (
    <li className="classification-attempt" data-kind={attempt.kind} data-current={attempt.current}>
      <p className="classification-attempt-head">{head.filter(Boolean).join(' · ')}</p>
      {attempt.kind === 'error' && (
        <p className="classification-attempt-error">
          {t('classifications.errorType')} {attempt.error_type && <code>{attempt.error_type}</code>}{' '}
          {attempt.caused_by_request ? t('classifications.causedByRequest') : t('classifications.notCausedByRequest')}
        </p>
      )}
      <OutsideText label={t('classifications.reason')} text={attempt.reason} />
      <OutsideText label={t('classifications.returnedText')} text={attempt.returned_text} />
      <OutsideText label={t('classifications.refusalReason')} text={attempt.refusal_reason} />
    </li>
  )
}

/**
 * Text a model or a provider wrote, apart from what code made. It is the content of a `<pre>`, so
 * React shows it exactly as written: never as HTML or Markdown, and no address in it becomes a
 * link (SEC-06).
 */
function OutsideText({ label, text }: { label: string; text: string | null | undefined }) {
  if (!text) return null
  return (
    <div className="classification-outside">
      <p className="classification-outside-label">{label}</p>
      <pre className="classification-outside-text">{text}</pre>
    </div>
  )
}
