import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ChevronRight } from 'lucide-react'
import { type FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { deleteJson, type NewConversation, postJson, type WorkAccountSummary } from '../api/client'
import { authorizeCommand } from './authorizeCommand'
import { CopyText } from './CopyText'
import { workAccountPath, workAccountQuery } from './workAccountQuery'

// The server asks for the same (REM-01).
const SHORTEST = 12

/**
 * The account that runs the commands administrators approve on a server, apart from the scan
 * account (REM-01). The agent makes its key and locks it with the passphrase typed here, which is
 * kept nowhere and leaves this form as soon as it is sent. It is read only when the panel is opened.
 */
export function WorkAccount({ server }: { server: string }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const [open, setOpen] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const path = workAccountPath(server)
  const { queryKey: key, queryFn } = workAccountQuery(server)
  const account = useQuery({ queryKey: key, queryFn, enabled: open })

  /** Make a remediation conversation for this server, and open it. */
  async function start() {
    setBusy(true)
    setError(null)
    try {
      const { id } = await postJson<NewConversation>('/api/chat/work', { server })
      window.location.hash = `#/c/${id}`
    } catch (e) {
      setError(t('servers.work.startFailed', { reason: e instanceof Error ? e.message : String(e) }))
      setBusy(false)
    }
  }

  async function remove() {
    if (!window.confirm(t('servers.work.confirmRemove', { name: server }))) return
    setBusy(true)
    setError(null)
    try {
      await deleteJson(path)
    } catch (e) {
      setError(t('servers.work.removeFailed', { reason: e instanceof Error ? e.message : String(e) }))
    } finally {
      setBusy(false)
      await client.invalidateQueries({ queryKey: key })
    }
  }

  return (
    <details className="server-key" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>
        <ChevronRight size={15} className="ask-chevron" aria-hidden="true" />
        {t('servers.work.title')}
      </summary>
      <p className="server-key-lead">{t('servers.work.lead')}</p>
      {account.isError ? (
        <p role="alert" className="ask-error">
          {t('servers.work.failed', { reason: account.error.message })}
        </p>
      ) : !account.isSuccess ? (
        <p className="server-key-lead">{t('servers.work.loading')}</p>
      ) : account.data.user ? (
        <>
          <Registered user={account.data.user} line={account.data.authorized_key ?? null} />
          <div className="form-actions">
            <button type="button" className="button button-primary" disabled={busy} onClick={() => void start()}>
              {t('servers.work.start')}
            </button>
            <a className="button" href={`#/fix/${server}`}>
              {t('servers.work.runbooks')}
            </a>
            <button type="button" className="button button-quiet" disabled={busy} onClick={() => void remove()}>
              {t('servers.work.remove')}
            </button>
          </div>
        </>
      ) : (
        <Register server={server} path={path} onSaved={(saved) => client.setQueryData(key, saved)} />
      )}
      {error && (
        <p role="alert" className="ask-error">
          {error}
        </p>
      )}
    </details>
  )
}

/** What to put on the server: the key's public line. The private key never comes here. */
function Registered({ user, line }: { user: string; line: string | null }) {
  const { t } = useTranslation()
  const command = line && authorizeCommand(user, line)
  return (
    <dl className="server-key-values">
      <dt>{t('servers.work.user')}</dt>
      <dd>
        <code>{user}</code>
      </dd>
      {line && (
        <>
          <dt>{t('servers.key.line')}</dt>
          <dd>
            <code>{line}</code>
            <CopyText text={line} label={t('servers.key.copyLine')} />
          </dd>
        </>
      )}
      {command && (
        <>
          <dt>{t('servers.key.command')}</dt>
          <dd>
            <code>{command}</code>
            <CopyText text={command} label={t('servers.key.copyCommand')} />
          </dd>
        </>
      )}
      <dd className="server-key-note">{t('servers.work.sudoHint')}</dd>
    </dl>
  )
}

interface RegisterProps {
  server: string
  path: string
  onSaved: (account: WorkAccountSummary) => void
}

function Register({ server, path, onSaved }: RegisterProps) {
  const { t } = useTranslation()
  const [user, setUser] = useState('')
  const [passphrase, setPassphrase] = useState('')
  const [again, setAgain] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function save(event: FormEvent) {
    event.preventDefault()
    // A mistyped passphrase could never open the key it locks.
    if (passphrase !== again) {
      setError(t('servers.work.different'))
      return
    }
    setSaving(true)
    setError(null)
    try {
      onSaved(await postJson<WorkAccountSummary>(path, { user: user.trim(), passphrase }))
    } catch (e) {
      setError(t('servers.work.saveFailed', { reason: e instanceof Error ? e.message : String(e) }))
      setSaving(false)
    }
  }

  const secret = { type: 'password', autoComplete: 'new-password', required: true, minLength: SHORTEST, maxLength: 128 }
  return (
    <form className="server-form" onSubmit={(event) => void save(event)}>
      <fieldset disabled={saving}>
        <div className="field">
          <label htmlFor={`work-user-${server}`}>{t('servers.work.user')}</label>
          <input
            id={`work-user-${server}`}
            value={user}
            onChange={(e) => setUser(e.target.value)}
            required
            autoComplete="off"
            spellCheck={false}
            placeholder="fixer"
          />
          <p className="field-hint">{t('servers.work.userHint')}</p>
        </div>
        <div className="field">
          <label htmlFor={`work-passphrase-${server}`}>{t('servers.work.passphrase')}</label>
          <input
            id={`work-passphrase-${server}`}
            {...secret}
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
          />
          <p className="field-hint">{t('servers.work.passphraseHint')}</p>
        </div>
        <div className="field">
          <label htmlFor={`work-again-${server}`}>{t('servers.work.again')}</label>
          <input id={`work-again-${server}`} {...secret} value={again} onChange={(e) => setAgain(e.target.value)} />
        </div>
      </fieldset>
      <div className="form-actions">
        <button type="submit" className="button button-primary" disabled={saving}>
          {saving ? t('servers.work.saving') : t('servers.work.save')}
        </button>
      </div>
      {error && (
        <p role="alert" className="page-error">
          {error}
        </p>
      )}
    </form>
  )
}
