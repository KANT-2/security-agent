import { CircleAlert } from 'lucide-react'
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
    <div role="alert" className="problem problem-model">
      <CircleAlert size={17} aria-hidden="true" />
      <div className="problem-text">
        <p>
          <strong>{limit ? t('failure.limit') : failure.kind === 'refusal' ? t('failure.refusal') : t('failure.error')}</strong>{' '}
          {limit ? t('failure.limitAdvice') : t('failure.advice')}
        </p>
        {/* What the provider said, in its own words: often what has to be put right. */}
        {!limit && (
          <details open>
            <summary>{t('problem.details')}</summary>
            <code>{failure.reason}</code>
          </details>
        )}
      </div>
      <button type="button" className="button" disabled={!canRetry} onClick={onRetry}>
        {t('failure.retry')}
      </button>
    </div>
  )
}
