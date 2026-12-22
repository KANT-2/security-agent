import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Lock, LockOpen, Wrench } from 'lucide-react'
import { type FormEvent, useId, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { postJson, type WorkAccountSummary } from '../api/client'
import { serverLink } from './useRoute'
import { workAccountPath, workAccountQuery } from '../servers/workAccountQuery'
import { Problem } from '../common/Problem'
import { asError } from '../common/asError'

/**
 * What a remediation conversation is for, and its key (REM-01). The administrator opens the work
 * account's key with its passphrase here; it closes by itself after an hour, so this looks again
 * every minute. `onShell` opens their own shell on the server beside the page (REM-02). With `runbook` no model proposes anything. The passphrase leaves the form as soon as it is sent.
 */
export function WorkBar({ server, runbook = false, onShell }: { server: string; runbook?: boolean; onShell?: (server: string) => void }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const id = useId()
  const query = workAccountQuery(server)
  const account = useQuery({ ...query, refetchInterval: 60_000 })
  const [passphrase, setPassphrase] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<Error | null>(null)

  async function change(action: 'unlock' | 'lock', body: object) {
    setSaving(true)
    setError(null)
    setPassphrase('')
    try {
      client.setQueryData(query.queryKey, await postJson<WorkAccountSummary>(`${workAccountPath(server)}/${action}`, body))
    } catch (e) {
      setError(asError(e))
    } finally {
      setSaving(false)
    }
  }

  function unlock(event: FormEvent) {
    event.preventDefault()
    void change('unlock', { passphrase })
  }

  const { user, unlocked } = account.data ?? {}
  return (
    <section className="work-bar" aria-label={t('work.label')}>
      <p className="work-bar-lead">
        <Wrench size={16} aria-hidden="true" />
        <span>
          <Trans i18nKey={runbook ? 'work.leadRunbook' : 'work.lead'} components={{ server: <code>{server}</code> }} />
        </span>
      </p>
      {account.isError ? (
        <Problem title={t('work.failed')} error={account.error} onRetry={() => account.refetch()} retrying={account.isFetching} />
      ) : account.isSuccess && !user ? (
        <p className="ask-error">
          {t('work.noAccount')} <a href={serverLink(server, 'settings')}>{t('work.toServers')}</a>
        </p>
      ) : account.isSuccess && unlocked ? (
        <p className="work-bar-key" role="status">
          <LockOpen size={16} aria-hidden="true" />
          <span className="work-bar-state">{t('work.open')}</span>
          <button type="button" className="button button-quiet" disabled={saving} onClick={() => void change('lock', {})}>
            {t('work.lock')}
          </button>
          {onShell && (
            <button type="button" className="button" onClick={() => onShell(server)}>
              {t('work.shell')}
            </button>
          )}
        </p>
      ) : (
        account.isSuccess && (
          <form className="work-bar-key" onSubmit={unlock}>
            <label htmlFor={id}>
              <Lock size={16} aria-hidden="true" />
              {t('work.passphrase')}
            </label>
            <input
              id={id}
              type="password"
              autoComplete="off"
              required
              value={passphrase}
              disabled={saving}
              onChange={(e) => setPassphrase(e.target.value)}
            />
            <button type="submit" className="button" disabled={saving}>
              {saving ? t('work.unlocking') : t('work.unlock')}
            </button>
          </form>
        )
      )}
      {error && (
        <Problem title={t('work.changeFailed')} error={error} />
      )}
    </section>
  )
}
