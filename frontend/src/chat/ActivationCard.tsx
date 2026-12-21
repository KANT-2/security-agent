import { useQuery } from '@tanstack/react-query'
import type { TFunction } from 'i18next'
import { Ban, ChevronRight, CircleCheck, Clock, ShieldCheck } from 'lucide-react'
import { Fragment, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { type CheckDetail, type CheckTrials, getJson, type ServerSummary } from '../api/client'
import type { ActivationRequest } from '../api/events'
import { SourceView } from '../checks/SourceView'
import { TryCheck } from '../checks/TryCheck'
import { trialsKey } from '../checks/trialsKey'
import { withHiddenShown } from '../checks/withHiddenShown'
import type { Decision } from './conversation'
import { Verdict } from './Verdict'

/** The most characters outside ASCII listed one by one: a text in Korean has many. */
const MOST_UNUSUAL = 8

interface Props {
  request: ActivationRequest
  decision: Decision | 'pending' | 'skipped'
  onDecide: (decision: Decision) => Promise<void>
  /** Whether the user is an administrator: only they decide; others see it waiting (WEB-01). */
  canDecide?: boolean
}

/**
 * A check the model wrote, asking the administrator to apply it (SRV-04). The code is open while
 * the request waits; once decided, the card keeps only the outcome. The code is compared with the
 * version in use, which applying this one replaces, and the check cannot be applied before that
 * and the examples are on the screen, and before an administrator saw its verdict on a server. The
 * server refuses it too. The administrator chooses the server, not the model. The decision is saved
 * through the check API before the conversation goes on.
 */
export function ActivationCard({ request, decision, onDecide, canDecide = true }: Props) {
  const { t } = useTranslation()
  const { check, version } = request
  const pending = decision === 'pending'
  const deciding = pending && canDecide
  const detail = useQuery({
    queryKey: ['check', check, version],
    queryFn: () => getJson<CheckDetail>(`/api/checks/${encodeURIComponent(check)}/${version}`),
  })
  const servers = useQuery({
    queryKey: ['servers'],
    queryFn: () => getJson<ServerSummary[]>('/api/servers'),
    enabled: deciding,
  })
  const seen = useQuery({
    queryKey: trialsKey(check, version),
    queryFn: () => getJson<CheckTrials>(`/api/checks/${encodeURIComponent(check)}/${version}/trials`),
    enabled: deciding,
  })
  const [chosen, setChosen] = useState('')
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

  const names = servers.data?.map((each) => each.name) ?? []
  const server = names.length === 1 ? names[0] : chosen
  const ready = !saving && detail.data !== undefined && seen.data?.needed === false
  const unread = detail.error ?? (deciding ? (servers.error ?? seen.error) : null)
  const examples = detail.data?.examples
  const packages = examples?.some((example) => example.packages.length > 0)
  const replaces = detail.data?.replaces ?? null
  const unusual = detail.data?.unusual_characters ?? []
  const advisories = detail.data?.advisories ?? []
  const scopeChanged = replaces !== null && replaces.advisories.join() !== advisories.join()
  return (
    <article className="ask" aria-label={t('activation.label', { check, version })}>
      <header className="ask-head">
        <span className="ask-icon" aria-hidden="true">
          <ShieldCheck size={18} />
        </span>
        {/* The check's name comes from the model: it is given as the content of a component,
            never as a Trans value, so it stays plain text (SEC-06). */}
        <div className="ask-title">
          <h3>
            <Trans i18nKey="activation.title" values={{ version }} components={{ check: <code>{check}</code> }} />
          </h3>
          <p>
            {t('activation.summary')}
          </p>
        </div>
      </header>

      <details className="ask-section" open={pending}>
        <summary>
          <ChevronRight className="ask-chevron" size={16} aria-hidden="true" />
          {replaces === null
            ? t('activation.source')
            : t('activation.changesSince', { version: replaces.version, servers: replaces.servers.join(', ') })}
          {detail.data && replaces === null && <span className="ask-section-note">{t('activation.noneInUse')}</span>}
        </summary>
        <SourceView source={request.source} before={replaces?.source ?? null} />
      </details>

      {detail.data && (
        <div className="ask-scope">
          <p>
            <Scope advisories={advisories} />
          </p>
          {scopeChanged && (
            <p className="ask-scope-before">
              {t('activation.scope.before', { version: replaces.version })} <Scope advisories={replaces.advisories} />
            </p>
          )}
        </div>
      )}

      {unusual.length > 0 && (
        <div className="ask-note">
          <p>{t('activation.unusual.note')}</p>
          <ul>
            {unusual.slice(0, MOST_UNUSUAL).map(({ line, character, code, name }) => (
              <li key={`${line} ${code}`}>
                {t('activation.unusual.at', { line })} <code>{character}</code> ({code} {name})
              </li>
            ))}
          </ul>
          {unusual.length > MOST_UNUSUAL && <p>{t('activation.unusual.more', { count: unusual.length - MOST_UNUSUAL })}</p>}
        </div>
      )}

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
                          <code>{withHiddenShown(p)}</code>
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
      {unread && <p className="ask-note">{t('activation.detailFailed', { reason: unread.message })}</p>}

      {deciding && servers.data && seen.data && (
        <TryCheck check={check} version={version} servers={names} server={server} onChoose={setChosen} seen={seen.data} />
      )}

      <footer className="ask-actions">
        {pending && !canDecide ? (
          <p className="ask-outcome ask-outcome-waiting">
            <Clock size={16} aria-hidden="true" />
            {t('activation.adminDecides')}
          </p>
        ) : pending ? (
          <>
            <button type="button" className="button" disabled={!ready} onClick={() => decide({ kind: 'all' })}>
              {t('activation.applyAll')}
            </button>
            {server && (
              <button type="button" className="button" disabled={!ready} onClick={() => decide({ kind: 'server', server })}>
                {t('activation.applyServer', { server })}
              </button>
            )}
            <button type="button" className="button button-quiet" disabled={saving} onClick={() => decide({ kind: 'dismissed' })}>
              {t('activation.dismiss')}
            </button>
            {seen.data?.needed && <p className="ask-needed">{t('activation.try.needed')}</p>}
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

/** On which of the servers it is applied to a check runs: its ids come from the model (CHK-03). */
function Scope({ advisories }: { advisories: string[] }) {
  const { t } = useTranslation()
  if (advisories.length === 0) return t('activation.scope.always')
  return (
    <>
      {t('activation.scope.only')}{' '}
      {advisories.map((id, i) => (
        <Fragment key={id}>
          {i > 0 && ', '}
          <code>{id}</code>
        </Fragment>
      ))}
    </>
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
  return octal && typeof value === 'number' ? `0o${value.toString(8)}` : withHiddenShown(JSON.stringify(value))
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
