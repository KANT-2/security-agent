import { useQueryClient } from '@tanstack/react-query'
import { type ClipboardEvent, type FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type PageSession, postJson } from '../api/client'
import { refusal } from './refusal'

/**
 * A login, a password and a code from the authenticator app or a recovery code (WEB-01). The saved
 * recovery codes can be pasted whole: the server spends the first one not used yet.
 */
export function SignInForm() {
  const { t } = useTranslation()
  const client = useQueryClient()
  const [login, setLogin] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [sending, setSending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  // Browsers put pasted lines in one line, with spaces or, by the standard, without: keep every
  // code apart and in view.
  function pasteLines(event: ClipboardEvent<HTMLInputElement>) {
    const text = event.clipboardData.getData('text/plain').trim()
    if (!/[\r\n]/.test(text)) return
    event.preventDefault()
    setCode(text.split(/\s+/).join(' '))
  }

  async function submit(event: FormEvent) {
    event.preventDefault()
    setSending(true)
    setError(null)
    try {
      const session = await postJson<PageSession>('/api/auth/sign-in', { login: login.trim(), password, code: code.trim() })
      // Nothing read for someone else stays for this user.
      client.removeQueries({ predicate: (query) => query.queryKey[0] !== 'session' })
      client.setQueryData(['session'], session)
    } catch (e) {
      setError(refusal(e, t))
      setPassword('')
      setCode('')
    } finally {
      setSending(false)
    }
  }

  return (
    <form className="auth-form" onSubmit={submit}>
      <div className="field">
        <label htmlFor="sign-in-login">{t('auth.login')}</label>
        <input
          id="sign-in-login"
          value={login}
          onChange={(event) => setLogin(event.target.value)}
          autoComplete="username"
          autoCapitalize="none"
          spellCheck={false}
          required
        />
      </div>
      <div className="field">
        <label htmlFor="sign-in-password">{t('auth.password')}</label>
        <input
          id="sign-in-password"
          type="password"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          autoComplete="current-password"
          required
        />
      </div>
      <div className="field">
        <label htmlFor="sign-in-code">{t('auth.code')}</label>
        <input
          id="sign-in-code"
          value={code}
          onChange={(event) => setCode(event.target.value)}
          onPaste={pasteLines}
          aria-describedby="sign-in-code-hint"
          autoComplete="one-time-code"
          autoCapitalize="characters"
          spellCheck={false}
          required
        />
        <p id="sign-in-code-hint" className="field-hint">
          {t('auth.codeHint')}
        </p>
      </div>
      {error && (
        <p role="alert" className="page-error">
          {error}
        </p>
      )}
      <div className="form-actions">
        <button type="submit" className="button button-primary" disabled={sending}>
          {t('auth.signIn')}
        </button>
      </div>
    </form>
  )
}
