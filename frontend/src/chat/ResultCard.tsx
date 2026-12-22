import { BellRing, ListChecks } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { PostedResult } from '../api/client'
import { AssistantText } from './AssistantText'
import { serverLink } from './useRoute'
import { ReportView } from './ReportView'
import { formatTime } from './resultText'
import { failureWords } from '../common/failureWords'

interface Props {
  result: PostedResult
  postedAt: string | null
  /** Whether the reader can fix and hide things: then each leads to where that is done. */
  canDecide?: boolean
}

/**
 * What a scheduled job posted in the main conversation (WEB-02): a scheduled scan, or the
 * classification of new vulnerabilities. The verdicts are drawn from what code made; the
 * model's summary is shown apart, as text without HTML (AGT-03, SEC-06). Server, package and
 * check names are given as text, never as markup.
 */
export function ResultCard({ result, postedAt, canDecide = false }: Props) {
  const { t, i18n } = useTranslation()
  const time = postedAt ? formatTime(postedAt, i18n.language) : null
  if (result.classification) return <ClassificationCard text={result.classification} time={time} />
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
        <p className="result-body">{failureWords(result.failure)}</p>
      ) : (
        <div className="result-body">
          <p className="result-made-by">{t('result.byCode')}</p>
          {result.reports.map((report) => (
            <div key={report.server}>
              <ReportView report={report} fixes={canDecide} />
              {canDecide && (
                <a className="button" href={serverLink(report.server)} aria-label={t('result.toServerOf', { server: report.server })}>
                  {t('result.toServer')}
                </a>
              )}
            </div>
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

/**
 * What classifying new vulnerabilities posted (AGT-05). Code wrote all of it, but the IDs and package
 * names come from outside, so it is shown exactly as it is: no Markdown, no HTML (SEC-06).
 */
function ClassificationCard({ text, time }: { text: string; time: string | null }) {
  const { t } = useTranslation()
  return (
    <article className="ask result-card" aria-label={t('result.classificationLabel')}>
      <header className="ask-head">
        <span className="ask-icon" aria-hidden="true">
          <ListChecks size={18} />
        </span>
        <div className="ask-title">
          <h3>{t('result.classificationTitle')}</h3>
          {time && <p>{t('result.posted', { time })}</p>}
        </div>
      </header>
      <div className="result-body">
        <p className="result-made-by">{t('result.classificationByCode')}</p>
        <pre className="result-classification">{text}</pre>
      </div>
    </article>
  )
}
