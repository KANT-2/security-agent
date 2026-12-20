import { useQuery } from '@tanstack/react-query'
import type { TFunction } from 'i18next'
import { Ban, ChevronRight, CircleCheck, Clock, ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { type CheckDetail, getJson } from '../api/client'
import type { ActivationRequest } from '../api/events'
import { lineDiff } from '../checks/lineDiff'
import type { Decision } from './conversation'
import { Verdict } from './Verdict'

interface Props {
  request: ActivationRequest
  decision: Decision | 'pending' | 'skipped'
  onDecide: (decision: Decision) => Promise<void>
  /** Whether the user is an administrator: only they decide; others see it waiting (WEB-01). */
  canDecide?: boolean
}

/**
 * A check the model wrote, asking the administrator to apply it (SRV-04). The code is open while
 * the request waits; once decided, the card keeps only the outcome. The decision is saved through
 * the check API before the conversation goes on.
 */
export function ActivationCard({ request, decision, onDecide, canDecide = true }: Props) {
  const { t } = useTranslation()
  const { check, version, server } = request
  const detail = useQuery({
    queryKey: ['check', check, version],
    queryFn: () => getJson<CheckDetail>(`/api/checks/${encodeURIComponent(check)}/${version}`),
  })
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function decide(next: Decision) {
    setSaving(true)
    setError(null)
    try {
      await onDecide(next)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setSaving(false)
    }
  }

  const pending = decision === 'pending'
  const examples = detail.data?.examples
  const packages = examples?.some((example) => example.packages.length > 0)
  const previous = detail.data?.previous_source ?? null
  const marks = {
    same: { sign: ' ', label: t('activation.lines.same') },
    added: { sign: '+', label: t('activation.lines.added') },
    removed: { sign: '−', label: t('activation.lines.removed') },
  }
  return (
    <article className="ask" aria-label={t('activation.label', { check, version })}>
      <header className="ask-head">
        <span className="ask-icon" aria-hidden="true">
          <ShieldCheck size={18} />
        </span>
        {/* The check and server names come from the model and the store: they are given as the
            content of components, never as Trans values, so they stay plain text (SEC-06). */}
        <div className="ask-title">
          <h3>
            <Trans i18nKey="activation.title" values={{ version }} components={{ check: <code>{check}</code> }} />
          </h3>
          <p>
            <Trans i18nKey="activation.summary" components={{ server: <code>{server}</code> }} />
          </p>
        </div>
      </header>

      <details className="ask-section" open={pending}>
        <summary>
          <ChevronRight className="ask-chevron" size={16} aria-hidden="true" />
          {previous === null ? t('activation.source') : t('activation.changesSince', { version: version - 1 })}
        </summary>
        <pre className="source">
          {previous === null
            ? request.source.split('\n').map((line, i) => (
                <span key={i} className="line">
                  {line}
                </span>
              ))
            : lineDiff(previous, request.source).map((line, i) => (
                <span key={i} className={`line line-${line.kind}`}>
                  <span className="line-mark" aria-label={marks[line.kind].label}>
                    {marks[line.kind].sign}
                  </span>
                  {line.text}
                </span>
              ))}
        </pre>
      </details>

      {examples && examples.length > 0 && (
        <details className="ask-section">
          <summary>
            <ChevronRight className="ask-chevron" size={16} aria-hidden="true" />
            {t('activation.examples', { count: examples.length })}
            <span className="ask-section-note">{tally(examples.map((example) => example.expected), t)}</span>
          </summary>
          <table className="examples">
            <thead>
              <tr>
                <th scope="col">{t('activation.expected')}</th>
                <th scope="col">{t('activation.facts')}</th>
                {packages && <th scope="col">{t('activation.packages')}</th>}
              </tr>
            </thead>
            <tbody>
              {examples.map((example, i) => (
                <tr key={i}>
                  <td>
                    <Verdict status={example.expected} />
                  </td>
                  <td>
                    {Object.keys(example.facts).length === 0 && <span className="none">{t('activation.noFacts')}</span>}
                    {Object.entries(example.facts).map(([key, value]) => (
                      <div key={key}>
                        <code>{key}</code> = <code>{shown(value, example.octal?.includes(key) ?? false)}</code>
                      </div>
                    ))}
                  </td>
                  {packages && (
                    <td>
                      {example.packages.length === 0 && <span className="none">{t('activation.noPackages')}</span>}
                      {example.packages.map((p) => (
                        <div key={p}>
                          <code>{p}</code>
                        </div>
                      ))}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      )}
      {detail.error && <p className="ask-note">{t('activation.detailFailed', { reason: detail.error.message })}</p>}

      <footer className="ask-actions">
        {pending && !canDecide ? (
          <p className="ask-outcome ask-outcome-waiting">
            <Clock size={16} aria-hidden="true" />
            {t('activation.adminDecides')}
          </p>
        ) : pending ? (
          <>
            <button type="button" className="button" disabled={saving} onClick={() => decide({ kind: 'all' })}>
              {t('activation.applyAll')}
            </button>
            <button type="button" className="button" disabled={saving} onClick={() => decide({ kind: 'server', server })}>
              {t('activation.applyServer', { server })}
            </button>
            <button type="button" className="button button-quiet" disabled={saving} onClick={() => decide({ kind: 'dismissed' })}>
              {t('activation.dismiss')}
            </button>
          </>
        ) : (
          <Outcome decision={decision} />
        )}
        {error && (
          <p role="alert" className="ask-error">
            {t('activation.saveFailed', { reason: error })}
          </p>
        )}
      </footer>
    </article>
  )
}

function Outcome({ decision }: { decision: Decision | 'skipped' }) {
  const { t } = useTranslation()
  if (decision === 'skipped') {
    return (
      <p className="ask-outcome ask-outcome-waiting">
        <Clock size={16} aria-hidden="true" />
        {t('activation.outcome.skipped')}
      </p>
    )
  }
  if (decision.kind === 'dismissed') {
    return (
      <p className="ask-outcome ask-outcome-dismissed">
        <Ban size={16} aria-hidden="true" />
        {t('activation.outcome.dismissed')}
      </p>
    )
  }
  return (
    <p className="ask-outcome ask-outcome-applied">
      <CircleCheck size={16} aria-hidden="true" />
      {decision.kind === 'all' ? t('activation.outcome.all') : t('activation.outcome.server', { server: decision.server })}
    </p>
  )
}

/** A fact's value as people read it: permission bits in octal, such as 0o640 (2026-12-19). */
function shown(value: unknown, octal: boolean): string {
  return octal && typeof value === 'number' ? `0o${value.toString(8)}` : JSON.stringify(value)
}

/** How many examples expect each verdict, in the order the verdicts are listed. */
function tally(expected: string[], t: TFunction): string {
  const labels: Record<string, string> = t('verdict', { returnObjects: true })
  return Object.keys(labels)
    .map((status) => [labels[status], expected.filter((e) => e === status).length] as const)
    .filter(([, count]) => count > 0)
    .map(([label, count]) => t('activation.tally', { label, count }))
    .join(', ')
}
