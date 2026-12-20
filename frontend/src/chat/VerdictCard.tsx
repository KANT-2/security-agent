import { ClipboardCheck } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { ServerReport } from '../api/client'
import { ReportView } from './ReportView'

/**
 * The verdicts the tools of one answer made, as code made them, whatever the model wrote about
 * them (AGT-03). Shown under the answer, live and when the conversation is read again.
 */
export function VerdictCard({ reports }: { reports: ServerReport[] }) {
  const { t } = useTranslation()
  return (
    <article className="ask result-card verdict-card" aria-label={t('verdicts.label')}>
      <header className="ask-head">
        <span className="ask-icon" aria-hidden="true">
          <ClipboardCheck size={18} />
        </span>
        <div className="ask-title">
          <h3>{t('verdicts.title')}</h3>
          <p>{t('verdicts.byCode')}</p>
        </div>
      </header>
      <div className="result-body">
        {reports.map((report, i) => (
          // A server may be checked more than once in one answer.
          <ReportView key={i} report={report} />
        ))}
      </div>
    </article>
  )
}
