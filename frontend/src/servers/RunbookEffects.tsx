import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import type { RunbookView } from '../api/client'

type Effect = RunbookView['steps'][number]['effect']

/** What each kind of restart leaves unread has words of its own, so its unknown is not repeated. */
const TOLD = ['library users', 'application', 'restart']

/**
 * What a fix touches on its server, told by code (#209, AGT-03). What is not known says so with
 * its reason, and is never left out (CHK-04). Reasons and names are text only (SEC-06).
 */
export function RunbookEffects({ effect, malicious }: { effect: Effect; malicious: boolean }) {
  const { t } = useTranslation()
  const { change, outcome, untested, reason, services } = effect
  const unknowns = effect.unknowns.filter((unknown) => !TOLD.includes(unknown.subject))
  const along = (['removed', 'upgraded', 'installed'] as const).filter((kind) => effect[kind].length > 0)
  return (
    <dl className="runbook-effects" aria-label={t('runbook.effect.title')}>
      {!malicious && (
        <>
          <Row title={t('runbook.effect.change')}>
            {change === 'unknown' ? <NotKnown why={t('runbook.effect.changes.unknown')} /> : t(`runbook.effect.changes.${change}`)}
          </Row>
          <Row title={t('runbook.effect.along')}>
            {outcome === 'unknown' ? (
              <NotKnown why={untested ? t(`runbook.effect.untested.${untested}`) : reason} />
            ) : (
              <>
                {outcome === 'failed' && <p>{t('runbook.effect.failed', { reason })}</p>}
                {outcome === 'passed' && along.length === 0 && <p>{t('runbook.effect.alone')}</p>}
                {along.map((kind) => (
                  <p key={kind}>{t(`runbook.effect.${kind}`, { n: effect[kind].length, names: effect[kind].join(', ') })}</p>
                ))}
                <p className="runbook-effect-note">{t('runbook.effect.testNote')}</p>
              </>
            )}
          </Row>
          {effect.together && (
            <Row title={t('runbook.effect.together.title')}>
              <Together together={effect.together} />
            </Row>
          )}
        </>
      )}
      <Row title={t('runbook.effect.stops')}>
        {effect.restart === 'reboot' && <p>{t('runbook.effect.reboot')}</p>}
        {effect.reboot_pending !== null && <p>{t(`runbook.effect.pending.${effect.reboot_pending ? 'yes' : 'no'}`)}</p>}
        {services.map((service) => (
          <p key={service.name}>
            <code>{service.name}</code> {t(service.running ? 'runbook.effect.running' : 'runbook.effect.stopped')}
          </p>
        ))}
        {effect.restart === 'library users' && <NotKnown why={t('runbook.effect.libraryUsers')} />}
        {effect.restart === 'application' && <NotKnown why={t('runbook.effect.application')} />}
        {effect.restart === 'unknown' && <NotKnown why={t('runbook.effect.noTable')} />}
        {unknowns.map((unknown) => (
          <NotKnown
            key={unknown.subject}
            subject={unknown.subject}
            why={`${t(`unknownReasons.${unknown.reason}`)}${unknown.detail ? ` (${unknown.detail})` : ''}`}
          />
        ))}
      </Row>
    </dl>
  )
}

/** Whether the fixed version can be had together with the server's other packages. */
function Together({ together }: { together: NonNullable<Effect['together']> }) {
  const { t } = useTranslation()
  const { outcome, untested, reason, removed, left_out: leftOut } = together
  if (outcome === 'unknown') return <NotKnown why={untested ? t(`runbook.effect.untested.${untested}`) : reason} />
  return (
    <>
      <p>{outcome === 'passed' ? t('runbook.effect.together.passed') : t('runbook.effect.together.failed', { reason })}</p>
      {removed.length > 0 && <p>{t('runbook.effect.together.removed', { n: removed.length, names: removed.join(', ') })}</p>}
      {leftOut > 0 && <p>{t('runbook.effect.together.leftOut', { n: leftOut })}</p>}
      <p className="runbook-effect-note">{t('runbook.effect.together.note')}</p>
    </>
  )
}

function Row({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div>
      <dt>{title}</dt>
      <dd>{children}</dd>
    </div>
  )
}

function NotKnown({ subject, why }: { subject?: string; why: string }) {
  const { t } = useTranslation()
  return (
    <p>
      {subject && <code>{subject}</code>} <strong>{t('verdict.unknown')}</strong>: {why}
    </p>
  )
}
