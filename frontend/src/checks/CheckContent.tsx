import { ChevronRight } from 'lucide-react'
import { Fragment } from 'react'
import { useTranslation } from 'react-i18next'
import type { CheckDetail } from '../api/client'
import { Verdict } from '../chat/Verdict'
import { SourceView } from './SourceView'
import { countOf, tally } from './tally'
import { withHiddenShown } from './withHiddenShown'

/** The most characters outside ASCII listed one by one: a text in Korean has many. */
const MOST_UNUSUAL = 8

interface Props {
  source: string
  /** What the check API tells of it, once it has. */
  detail: CheckDetail | undefined
  /** Whether the source starts open. */
  open: boolean
  /** Whether to show the source as a change to the older version in use, which applying it replaces. */
  compare?: boolean
}

/**
 * A version of a check as the administrator reads it (SRV-04): its source, where it runs, letters
 * in it that may pass for others, and the examples it was verified on. The model wrote it, so all
 * of it is shown as text (SEC-06).
 */
export function CheckContent({ source, detail, open, compare = true }: Props) {
  const { t } = useTranslation()
  const examples = detail?.examples
  const packages = examples?.some((example) => example.packages.length > 0)
  const replaces = (compare && detail?.replaces) || null
  const unusual = detail?.unusual_characters ?? []
  const advisories = detail?.advisories ?? []
  const scopeChanged = replaces !== null && replaces.advisories.join() !== advisories.join()
  return (
    <>
      <details className="ask-section" open={open}>
        <summary>
          <ChevronRight className="ask-chevron" size={16} aria-hidden="true" />
          {replaces === null
            ? t('activation.source')
            : t('activation.changesSince', { version: replaces.version, servers: replaces.servers.join(', ') })}
          {detail && compare && replaces === null && <span className="ask-section-note">{t('activation.noneInUse')}</span>}
        </summary>
        <SourceView source={source} before={replaces?.source ?? null} />
      </details>

      {detail && (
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
            <span className="ask-section-note">{tally(countOf(examples.map((example) => example.expected)), t)}</span>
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
    </>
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

/** A fact's value as people read it: permission bits in octal, such as 0o640 (2026-12-19). */
function shown(value: unknown, octal: boolean): string {
  return octal && typeof value === 'number' ? `0o${value.toString(8)}` : withHiddenShown(JSON.stringify(value))
}
