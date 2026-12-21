import { FileDiff } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { ClassificationSummary } from '../api/client'
import type { Notice } from './ClassificationControls'
import { ClassificationDetails } from './ClassificationDetails'
import { categoryLabel, STATUS_ICONS } from './labels'

/**
 * One vulnerability as the list gives it. All of it was made by code: the ID comes from the
 * vulnerability data and the servers are registered names, shown as plain text (SEC-06). The list
 * never has server addresses, notes or what a model wrote (SEC-04).
 */
export function ClassificationRow({ row, onNotice }: { row: ClassificationSummary; onNotice: (notice: Notice) => void }) {
  const { t } = useTranslation()
  const servers = row.servers ?? []
  const failed = row.status === 'needs_person' || row.status === 'unclassified'
  // Code answers "matching is enough" for malicious package records without keeping an answer.
  const triage = row.status === 'by_code' ? 'matching_is_enough' : row.triage
  // A person should look at it: no more attempts, or the data changed under an administrator's answer.
  const attention = row.status === 'needs_person' || row.data_changed
  const Status = STATUS_ICONS[row.status]
  return (
    <li
      className="server-row classification-row"
      data-status={row.status}
      data-attention={attention || undefined}
      aria-label={row.advisory_id}
    >
      <div className="server-head">
        <div className="server-id">
          <code className="server-name">{row.advisory_id}</code>
          <span className={`classification-category${row.category == null ? ' classification-category-none' : ''}`}>
            {categoryLabel(row.category, t)}
          </span>
        </div>
        <div className="classification-marks">
          <span className={`classification-status classification-status-${row.status}`}>
            <Status size={13} aria-hidden="true" />
            {t(`classifications.statuses.${row.status}`)}
          </span>
          {row.data_changed && (
            <span className="classification-changed">
              <FileDiff size={13} aria-hidden="true" />
              {t('classifications.dataChanged')}
            </span>
          )}
        </div>
      </div>
      <dl className="classification-facts">
        <div>
          <dt>{t('classifications.servers')}</dt>
          <dd>{servers.length > 0 ? servers.join(', ') : t('classifications.noServers')}</dd>
        </div>
        {triage && (
          <div>
            <dt>{t('classifications.answer')}</dt>
            <dd>{t(`classifications.triage.${triage}`)}</dd>
          </div>
        )}
        {row.status === 'decided' && row.decided_by && (
          <div>
            <dt>{t('classifications.decidedBy')}</dt>
            <dd>{row.decided_by}</dd>
          </div>
        )}
        {failed && row.failure && (
          <div>
            <dt>{row.status === 'needs_person' ? t('classifications.lastFailure') : t('classifications.lastAttempt')}</dt>
            <dd>
              {t(`classifications.kinds.${row.failure}`)}
              {row.error_type && (
                <>
                  {' '}
                  <code>{row.error_type}</code>
                </>
              )}
            </dd>
          </div>
        )}
        {failed && row.failures_in_a_row != null && (
          <div>
            <dt>{t('classifications.failuresInARow')}</dt>
            <dd>{t('classifications.times', { number: row.failures_in_a_row })}</dd>
          </div>
        )}
      </dl>
      {row.data_changed && <p className="classification-changed-note">{t('classifications.dataChangedNote')}</p>}
      <ClassificationDetails row={row} onNotice={onNotice} />
    </li>
  )
}
