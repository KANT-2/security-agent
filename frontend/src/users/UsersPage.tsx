import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getJson, postJson, type SetupCodeInfo, type UserSummary } from '../api/client'
import { CopyText } from '../servers/CopyText'
import { Problem } from '../common/Problem'
import { askConfirm } from '../common/askConfirm'
import { asError } from '../common/asError'

type Action = 'approve' | 'disable' | 'admin' | 'user' | 'setup-code'

/**
 * The users, for administrators (WEB-01): approving sign-ups, disabling, roles, and one-time
 * setup codes for those who lost their password or app. These are the administrator's
 * decisions, saved through the users API; the model never makes them (AGT-04).
 */
export function UsersPage({ me }: { me: string | null }) {
  const { t, i18n } = useTranslation()
  const client = useQueryClient()
  const users = useQuery({ queryKey: ['users'], queryFn: () => getJson<UserSummary[]>('/api/users') })
  const [busy, setBusy] = useState<number | null>(null)
  const [failed, setFailed] = useState<{ title: string; error: Error } | null>(null)
  const [setup, setSetup] = useState<SetupCodeInfo | null>(null)
  const date = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium' })

  async function act(user: UserSummary, action: Action) {
    if (action === 'disable' && !(await askConfirm(t('users.confirmDisable', { login: user.login }), t('confirm.disable')))) return
    if (action === 'user' && user.login === me && !(await askConfirm(t('users.confirmDemoteSelf'), t('confirm.change')))) return
    setBusy(user.id)
    setFailed(null)
    try {
      if (action === 'setup-code') {
        setSetup(await postJson<SetupCodeInfo>(`/api/users/${user.id}/setup-code`))
      } else if (action === 'admin' || action === 'user') {
        await postJson<UserSummary>(`/api/users/${user.id}/role`, { role: action })
      } else {
        await postJson<UserSummary>(`/api/users/${user.id}/${action}`)
      }
      await client.invalidateQueries({ queryKey: ['users'] })
      // Their own role may have changed what the page shows them.
      if (user.login === me) await client.invalidateQueries({ queryKey: ['session'] })
    } catch (e) {
      setFailed({ title: t('users.failed', { login: user.login }), error: asError(e) })
    } finally {
      setBusy(null)
    }
  }

  const setUpAddress = `${window.location.origin}${window.location.pathname}#/set-up`
  return (
    <div className="page">
      <div className="page-head">
        <h1>{t('users.title')}</h1>
        <p className="page-lead">{t('users.lead')}</p>
      </div>
      {setup && (
        <section className="setup-code" aria-labelledby="setup-code-title" role="status">
          <h2 id="setup-code-title">{t('users.setupCode.title', { login: setup.login })}</h2>
          <p className="setup-code-value">
            <code>{setup.code}</code>
            <CopyText text={setup.code} label={t('users.setupCode.copy')} />
          </p>
          <p className="page-note">{t('users.setupCode.how', { hours: setup.hours, address: setUpAddress })}</p>
          <p className="page-note">{t('users.setupCode.once')}</p>
          <div className="form-actions">
            <button type="button" className="button button-quiet" onClick={() => setSetup(null)}>
              {t('users.setupCode.close')}
            </button>
          </div>
        </section>
      )}
      {failed && (
        <Problem {...failed} />
      )}
      {users.isPending && <p className="page-note">{t('users.loading')}</p>}
      {users.isError && (
        <Problem title={t('users.loadFailed')} error={users.error} onRetry={() => users.refetch()} retrying={users.isFetching} />
      )}
      {users.isSuccess && (
        <ul className="server-list user-list">
          {waitingFirst(users.data).map((user) => (
            <li key={user.id} className="server-row user-row" aria-label={user.login}>
              <div className="server-head">
                <div className="server-id">
                  <span className="server-name">{user.login}</span>
                  {user.login === me && <span className="user-tag">{t('users.me')}</span>}
                  <span className="server-target">
                    {t(`users.roles.${user.role}`)} · {t(`users.statuses.${user.status}`)} ·{' '}
                    {t('users.since', { date: date.format(new Date(user.created_at)) })}
                  </span>
                </div>
                <div className="user-actions">
                  {user.status !== 'approved' && (
                    <button type="button" className="button button-primary" disabled={busy !== null} onClick={() => void act(user, 'approve')}>
                      {t(user.status === 'pending' ? 'users.approve' : 'users.enable')}
                    </button>
                  )}
                  {user.status === 'approved' && (
                    <button
                      type="button"
                      className="button"
                      disabled={busy !== null}
                      onClick={() => void act(user, user.role === 'admin' ? 'user' : 'admin')}
                    >
                      {t(user.role === 'admin' ? 'users.makeUser' : 'users.makeAdmin')}
                    </button>
                  )}
                  <button type="button" className="button" disabled={busy !== null} onClick={() => void act(user, 'setup-code')}>
                    {t('users.makeSetupCode')}
                  </button>
                  {user.status === 'approved' && (
                    <button type="button" className="button button-quiet" disabled={busy !== null} onClick={() => void act(user, 'disable')}>
                      {t('users.disable')}
                    </button>
                  )}
                </div>
              </div>
              {!user.can_sign_in && <p className="page-note user-note">{t('users.noCredentials')}</p>}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

/** Those who wait for an approval first; the others stay in the order the API gives. */
function waitingFirst(users: UserSummary[]): UserSummary[] {
  return [...users].sort((a, b) => Number(b.status === 'pending') - Number(a.status === 'pending'))
}
