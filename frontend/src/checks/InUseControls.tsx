import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type CheckTrials, getJson, type InUseSummary, postJson, type ServerSummary } from '../api/client'
import { CHECK_LISTS } from './checkLists'
import { decideCheck } from './decideCheck'
import { TryCheck } from './TryCheck'
import { trialsKey } from './trialsKey'
import { Pager } from '../common/Pager'
import { usePaged } from '../common/usePaged'
import { Problem } from '../common/Problem'
import { asError } from '../common/asError'
import { askConfirm } from '../common/askConfirm'

interface Props {
  check: InUseSummary
  /** The other versions of the check in use. */
  others: InUseSummary[]
  onDecided: (notice: string) => void
}

/**
 * Turning a version off on a server or everywhere, and applying it to more servers (SRV-04).
 *
 * Where an older version is active too, turning this one off brings that one back, which is asked
 * and told: an administrator who means to stop the check has to turn both off. A version with a
 * newer one in use is only turned off here, as applying it to more servers would go back to it.
 */
export function InUseControls({ check, others, onDecided }: Props) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const { name, version } = check
  const base = `/api/checks/${encodeURIComponent(name)}/${version}`
  const active = [...check.servers, ...Object.keys(check.replaced)].sort()
  const outdated = others.some((other) => other.version > version)
  const servers = useQuery({
    queryKey: ['servers'],
    queryFn: () => getJson<ServerSummary[]>('/api/servers'),
    enabled: !outdated,
  })
  const seen = useQuery({
    queryKey: trialsKey(name, version),
    queryFn: () => getJson<CheckTrials>(`${base}/trials`),
    enabled: !outdated,
  })
  const [chosen, setChosen] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<Error | null>(null)

  const more = servers.data?.map((each) => each.name).filter((each) => !active.includes(each)) ?? []
  // One applied before trials were asked for has none yet, and the server refuses it (SRV-04).
  const ready = !saving && seen.data?.needed === false
  const server = more.length === 1 ? more[0] : more.includes(chosen) ? chosen : ''
  const unread = servers.error ?? seen.error

  /** The older version a server goes back to once this one is off there, if any. */
  function under(where: string): number | null {
    const older = others.filter((other) => other.version < version && other.replaced[where] === version)
    return older.length > 0 ? Math.max(...older.map((other) => other.version)) : null
  }

  const { shown, pager } = usePaged(active, 10)

  async function save(change: () => Promise<unknown>, notice: string) {
    setSaving(true)
    setError(null)
    try {
      await change()
      onDecided(notice)
      await client.invalidateQueries({ queryKey: CHECK_LISTS })
    } catch (e) {
      setError(asError(e))
    } finally {
      setSaving(false)
    }
  }

  async function turnOff(where: string | null) {
    const back = (where ? [where] : active).flatMap((each) => {
      const older = under(each)
      return older === null ? [] : [t('inUse.goesBackOn', { server: each, version: older })]
    })
    const after = back.length > 0 ? t('inUse.goesBack', { servers: back.join(', ') }) : ''
    const ask = where ? t('inUse.confirmOff', { name, version, server: where }) : t('inUse.confirmOffAll', { name, version })
    if (!(await askConfirm([ask, after].filter(Boolean).join('\n\n'), t('confirm.off')))) return
    const last = where === null || active.length === 1
    const done = where ? t('inUse.off', { name, version, server: where }) : t('inUse.offAll', { name, version })
    void save(
      () => postJson(`${base}/deactivate`, where ? { server: where } : {}),
      [done, last ? t('inUse.draftAgain') : '', after].filter(Boolean).join(' '),
    )
  }

  return (
    <>
      <section className="try-check" aria-label={t('inUse.turnOffTitle')}>
        <h4>{t('inUse.turnOffTitle')}</h4>
        <ul className="check-servers">
          {shown.map((each) => (
            <li key={each}>
              <code>{each}</code>
              {each in check.replaced && <span className="try-check-time">{t('inUse.usedInstead', { version: check.replaced[each] })}</span>}
              <button
                type="button"
                className="button button-quiet"
                disabled={saving}
                aria-label={t('inUse.turnOffOn', { server: each })}
                onClick={() => void turnOff(each)}
              >
                {t('inUse.turnOff')}
              </button>
            </li>
          ))}
        </ul>
        <Pager {...pager} />
        {active.length > 1 && (
          <button type="button" className="button" disabled={saving} onClick={() => void turnOff(null)}>
            {t('inUse.turnOffAll')}
          </button>
        )}
      </section>

      {outdated && <p className="ask-note">{t('inUse.outdated')}</p>}
      {unread && <Problem title={t('inUse.moreFailed')} error={unread} onRetry={() => Promise.all([servers.refetch(), seen.refetch()])} />}
      {!outdated && more.length > 0 && seen.data && (
        <>
          <TryCheck check={name} version={version} servers={more} server={server} onChoose={setChosen} seen={seen.data} />
          <footer className="ask-actions">
            <button
              type="button"
              className="button"
              disabled={!ready}
              onClick={() => void save(() => decideCheck(name, version, { kind: 'all' }), t('checks.applied.all', { name, version }))}
            >
              {t('activation.applyAll')}
            </button>
            {server && (
              <button
                type="button"
                className="button"
                disabled={!ready}
                onClick={() =>
                  void save(() => decideCheck(name, version, { kind: 'server', server }), t('checks.applied.server', { name, version, server }))
                }
              >
                {t('activation.applyServer', { server })}
              </button>
            )}
            {seen.data.needed && <p className="ask-needed">{t('activation.try.needed')}</p>}
          </footer>
        </>
      )}
      {error && (
        <Problem title={t('activation.saveFailed')} error={error} />
      )}
    </>
  )
}
