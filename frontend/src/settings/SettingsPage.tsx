import type { TFunction } from 'i18next'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ApiError, getJson, postJson, type UserSettings } from '../api/client'
import { Problem } from '../common/Problem'
import { askConfirm } from '../common/askConfirm'
import { asError } from '../common/asError'

/**
 * The signed-in user's settings (WEB-01). Only this page changes them, never the model (AGT-04): with
 * nobody receiving scheduled scan results and no notification channel, the scan waits (OPS-01).
 */
export function SettingsPage() {
  const { t } = useTranslation()
  const client = useQueryClient()
  const settings = useQuery({
    queryKey: ['settings'],
    queryFn: () => getJson<UserSettings>('/api/settings'),
    // A refusal, such as no user or an ended session, is not tried again.
    retry: (count, error) => !(error instanceof ApiError && error.status < 500) && count < 2,
  })
  const [saving, setSaving] = useState(false)
  const [failed, setFailed] = useState<{ title: string; error: Error } | null>(null)

  async function receive(next: boolean) {
    const current = settings.data
    if (!current) return
    if (!next && current.interval_hours !== null && current.channels.length === 0 && !current.others_receive) {
      if (!(await askConfirm(t('settings.results.confirmPause'), t('confirm.off')))) return
    }
    setSaving(true)
    setFailed(null)
    try {
      const saved = await postJson<UserSettings>('/api/settings/results', { receive: next })
      client.setQueryData(['settings'], saved)
      // The main conversation's activity line says whether results come and scans wait.
      await client.invalidateQueries({ queryKey: ['main'] })
    } catch (e) {
      setFailed({ title: t('settings.failedSave'), error: asError(e) })
    } finally {
      setSaving(false)
    }
  }

  const noUser = settings.error instanceof ApiError && settings.error.status === 404
  return (
    <div className="page">
      <div className="page-head">
        <h1>{t('settings.title')}</h1>
        <p className="page-lead">{t('settings.lead')}</p>
      </div>
      <section className="page-card" aria-labelledby="settings-results">
        <h2 id="settings-results">{t('settings.results.title')}</h2>
        {settings.isPending && <p className="page-note">{t('settings.loading')}</p>}
        {noUser && <p className="page-note">{t('settings.noUser')}</p>}
        {settings.isError && !noUser && (
          <Problem title={t('settings.failed')} error={settings.error} onRetry={() => settings.refetch()} retrying={settings.isFetching} />
        )}
        {settings.data && (
          <>
            <label className="setting">
              <input
                type="checkbox"
                role="switch"
                checked={settings.data.receive_results}
                disabled={saving}
                onChange={(event) => void receive(event.target.checked)}
              />
              <span className="setting-text">
                <span className="setting-name">{t('settings.results.receive')}</span>
                <span className="setting-help">{t('settings.results.help')}</span>
              </span>
            </label>
            <p className="page-note setting-effect">{effect(settings.data, t)}</p>
          </>
        )}
        {failed && (
          <Problem {...failed} />
        )}
      </section>
    </div>
  )
}

/** What the choice does to the scheduled scan, with this server's channels (OPS-01). */
function effect(settings: UserSettings, t: TFunction): string {
  const hours = settings.interval_hours
  if (hours === null) return t('settings.results.noScans')
  if (settings.channels.length > 0) {
    return t('settings.results.withChannels', { channels: settings.channels.join(', '), hours })
  }
  if (settings.others_receive) return t('settings.results.othersReceive', { hours })
  return settings.receive_results ? t('settings.results.onlyHere', { hours }) : t('settings.results.paused', { hours })
}
