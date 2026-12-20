import { BellRing } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { PostedResult } from '../api/client'
import { AssistantText } from './AssistantText'
import { ReportView } from './ReportView'
import { formatTime } from './resultText'

interface Props {
  result: PostedResult
  postedAt: string | null
}

/**
 * What a scheduled scan posted in the main conversation (WEB-02). The verdicts are drawn from
 * what code made; the model's summary is shown apart, as text without HTML (AGT-03, SEC-06).
 * Server, package and check names are given as text, never as markup.
 */
export function ResultCard({ result, postedAt }: Props) {
  const { t, i18n } = useTranslation()
  const time = postedAt ? formatTime(postedAt, i18n.language) : null
  const failed = !!result.failure
  return (
    <article className="ask result-card" aria-label={t('result.label')}>
      <header className="ask-head">
        <span className="ask-icon" aria-hidden="true">
          <BellRing size={18} />
        </span>
        <div className="ask-title">
          <h3>{failed ? t('result.failedTitle') : t('result.title')}</h3>
          {time && <p>{t('result.posted', { time })}</p>}
        </div>
      </header>
      {failed ? (
        <p className="result-body">{t('result.failed', { failure: result.failure })}</p>
      ) : (
        <div className="result-body">
          <p className="result-made-by">{t('result.byCode')}</p>
          {result.reports.map((report) => (
            <ReportView key={report.server} report={report} />
          ))}
        </div>
      )}
      {!failed && <Summary result={result} />}
    </article>
  )
}

function Summary({ result }: { result: PostedResult }) {
  const { t } = useTranslation()
  if (!result.summary) {
    return <p className="result-summary-note">{t('result.noSummary', { note: result.note })}</p>
  }
  return (
    <section className="result-summary" aria-label={t('result.summary')}>
      <p className="result-heading">{t('result.summary')}</p>
      <div className="agent-text result-summary-text">
        <AssistantText text={result.summary} />
      </div>
      <p className="result-summary-note">{t('result.summaryNote')}</p>
    </section>
  )
}
