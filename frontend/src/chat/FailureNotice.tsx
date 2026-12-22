import { useTranslation } from 'react-i18next'
import type { Failure } from './conversation'

interface Props {
  failure: Failure
  canRetry: boolean
  onRetry: () => void
}

/** The model refused or failed. The user picks the next model; none is picked for them (MDL-04). */
export function FailureNotice({ failure, canRetry, onRetry }: Props) {
  const { t } = useTranslation()
  const limit = failure.kind === 'limit'
  return (
    <div role="alert" className="failure">
      <p className="failure-title">
        {limit ? t('failure.limit') : failure.kind === 'refusal' ? t('failure.refusal') : t('failure.error')}
      </p>
      {!limit && <p className="failure-reason">{failure.reason}</p>}
      <p>{limit ? t('failure.limitAdvice') : t('failure.advice')}</p>
      <button type="button" className="button" disabled={!canRetry} onClick={onRetry}>
        {t('failure.retry')}
      </button>
    </div>
  )
}
