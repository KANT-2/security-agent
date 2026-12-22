import { QueryClientContext } from '@tanstack/react-query'
import { CircleAlert } from 'lucide-react'
import { useContext } from 'react'
import { useTranslation } from 'react-i18next'
import { ApiError } from '../api/client'

/** What someone else changed meanwhile: reading the lists again shows how it is now. */
const CHANGED = new Set([
  'already_approved',
  'already_disabled',
  'check_missing',
  'check_not_active',
  'classification_missing',
  'command_decided',
  'command_missing',
  'fact_missing',
  'role_unchanged',
  'runbook_changed',
  'server_missing',
  'severity_not_lowerable',
  'suppression_ended',
  'suppression_not_open',
  'user_missing',
  'work_account_taken',
])

interface Props {
  /** What did not work, as a whole sentence. */
  title: string
  /** Why, as it was thrown or in the page's own words. */
  error?: Error | string | null
  /** Does it again, where doing so is safe: reading always is. */
  onRetry?: () => unknown
  retrying?: boolean
}

/**
 * Something that did not work, told the same way everywhere (WEB-01): what, why, and what to do
 * next. The words of the server or a library, in English, and the HTTP status are kept apart under
 * a fold: they are for whoever looks into it. They are text only (SEC-06).
 */
export function Problem({ title, error = null, onRetry, retrying = false }: Props) {
  const { t } = useTranslation()
  const client = useContext(QueryClientContext)
  const known = typeof error === 'string' || (error instanceof ApiError && error.explained)
  const why = error === null ? null : typeof error === 'string' ? error : known ? error.message : t('problem.unknown')
  const details = error instanceof Error ? technical(error, known) : ''
  const changed = !onRetry && client && error instanceof ApiError && CHANGED.has(error.code ?? '')
  const again = onRetry ?? (changed ? () => client.invalidateQueries() : null)
  return (
    <div role="alert" className="problem">
      <CircleAlert size={17} aria-hidden="true" />
      <div className="problem-text">
        <p>
          <strong>{title}</strong>
          {why && <> {why}</>}
        </p>
        {details && (
          <details open={!known}>
            <summary>{t('problem.details')}</summary>
            <code>{details}</code>
          </details>
        )}
      </div>
      {again && (
        <button type="button" className="button" disabled={retrying} onClick={() => void again()}>
          {t(changed ? 'problem.readAgain' : 'problem.retry')}
        </button>
      )}
    </div>
  )
}

function technical(error: Error, known: boolean): string {
  const status = error instanceof ApiError && error.status > 0 ? `HTTP ${error.status}` : ''
  if (!known) return [status, error.message].filter(Boolean).join(': ')
  // Known errors of the agent say all there is to say. A proxy in front of it says only a number.
  return error instanceof ApiError && !error.code ? status : ''
}
