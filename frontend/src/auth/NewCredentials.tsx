import { type FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ApiError, type EnrollmentInfo, postJson, type RecoveryCodes } from '../api/client'
import { AppEnrollment } from './AppEnrollment'
import { RecoveryCodesView } from './RecoveryCodesView'
import { refusal } from './refusal'

const SHORTEST = 12
const LONGEST = 128
// Refusals of what the first step asked, told only once the app's code is sent.
const ABOUT_ACCOUNT = new Set(['login_taken', 'login_invalid', 'password_length', 'password_blank'])

type Step =
  | { step: 'account' }
  | { step: 'app'; enrollment: EnrollmentInfo }
  | { step: 'codes'; codes: string[] }
  | { step: 'done' }

interface Props {
  /** Signing up asks an administrator for an account; setting up uses an administrator's code. */
  mode: 'sign-up' | 'set-up'
  onSignIn: () => void
}

/**
 * A password and an authenticator app, set in steps: the login and password, the app with its
 * QR code, then the recovery codes (WEB-01). Signing up waits for an administrator's approval;
 * setting up takes an administrator's one-time setup code and ends the user's sessions.
 */
export function NewCredentials({ mode, onSignIn }: Props) {
  const { t } = useTranslation()
  const [step, setStep] = useState<Step>({ step: 'account' })
  const [login, setLogin] = useState('')
  const [setupCode, setSetupCode] = useState('')
  const [password, setPassword] = useState('')
  const [again, setAgain] = useState('')
  const [sending, setSending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function enroll() {
    setSending(true)
    setError(null)
    try {
      const enrollment = await postJson<EnrollmentInfo>('/api/auth/enroll', { login: login.trim() })
      setStep({ step: 'app', enrollment })
    } catch (e) {
      setError(refusal(e, t))
    } finally {
      setSending(false)
    }
  }

  function next(event: FormEvent) {
    event.preventDefault()
    if (password.length < SHORTEST || password.length > LONGEST) {
      setError(t('auth.passwordLength', { shortest: SHORTEST, longest: LONGEST }))
    } else if (password !== again) {
      setError(t('auth.passwordsDiffer'))
    } else {
      void enroll()
    }
  }

  async function confirm(enrollment: EnrollmentInfo, code: string) {
    const form = { login: login.trim(), password, token: enrollment.token, code }
    try {
      const { codes } =
        mode === 'sign-up'
          ? await postJson<RecoveryCodes>('/api/auth/sign-up', form)
          : await postJson<RecoveryCodes>('/api/auth/set-up', { ...form, setup_code: setupCode.trim() })
      setPassword('')
      setAgain('')
      setStep({ step: 'codes', codes })
    } catch (e) {
      // Setting up says "wrong" only of the login or the setup code: the app's code has its own words.
      const wrongSetupCode = mode === 'set-up' && e instanceof ApiError && e.outcome === 'wrong'
      const message = wrongSetupCode ? t('auth.refused.wrongSetupCode') : refusal(e, t)
      const aboutAccount = e instanceof ApiError && e.code !== null && ABOUT_ACCOUNT.has(e.code)
      if (!wrongSetupCode && !aboutAccount) throw new Error(message)
      // Back to where it can be corrected, with what was typed still there.
      setStep({ step: 'account' })
      setError(message)
    }
  }

  if (step.step === 'app') {
    return (
      <AppEnrollment
        key={step.enrollment.token}
        enrollment={step.enrollment}
        onConfirm={(code) => confirm(step.enrollment, code)}
        onRestart={() => void enroll()}
      />
    )
  }
  if (step.step === 'codes') return (
      <RecoveryCodesView login={login.trim()} codes={step.codes} onDone={() => setStep({ step: 'done' })} />
    )
  if (step.step === 'done') {
    return (
      <section className="auth-step" aria-labelledby="done-title">
        <h2 id="done-title">{t(mode === 'sign-up' ? 'auth.signUp.doneTitle' : 'auth.setUp.doneTitle')}</h2>
        <p className="page-note">{t(mode === 'sign-up' ? 'auth.signUp.done' : 'auth.setUp.done')}</p>
        <div className="form-actions">
          <button type="button" className="button button-primary" onClick={onSignIn}>
            {t('auth.toSignIn')}
          </button>
        </div>
      </section>
    )
  }
  return (
    <form className="auth-form" onSubmit={next}>
      <p className="page-note">{t(mode === 'sign-up' ? 'auth.signUp.lead' : 'auth.setUp.lead')}</p>
      <div className="field">
        <label htmlFor="new-login">{t('auth.login')}</label>
        <input
          id="new-login"
          value={login}
          onChange={(event) => setLogin(event.target.value)}
          aria-describedby={mode === 'sign-up' ? 'new-login-hint' : undefined}
          autoComplete="username"
          autoCapitalize="none"
          spellCheck={false}
          required
        />
        {mode === 'sign-up' && (
          <p id="new-login-hint" className="field-hint">
            {t('auth.loginHint')}
          </p>
        )}
      </div>
      {mode === 'set-up' && (
        <div className="field">
          <label htmlFor="new-setup-code">{t('auth.setUp.code')}</label>
          <input
            id="new-setup-code"
            value={setupCode}
            onChange={(event) => setSetupCode(event.target.value)}
            autoComplete="off"
            autoCapitalize="characters"
            spellCheck={false}
            required
          />
        </div>
      )}
      <div className="field">
        <label htmlFor="new-password">{t(mode === 'sign-up' ? 'auth.password' : 'auth.newPassword')}</label>
        <input
          id="new-password"
          type="password"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          aria-describedby="new-password-hint"
          autoComplete="new-password"
          required
        />
        <p id="new-password-hint" className="field-hint">
          {t('auth.passwordHint', { shortest: SHORTEST })}
        </p>
      </div>
      <div className="field">
        <label htmlFor="new-password-again">{t('auth.passwordAgain')}</label>
        <input
          id="new-password-again"
          type="password"
          value={again}
          onChange={(event) => setAgain(event.target.value)}
          autoComplete="new-password"
          required
        />
      </div>
      {error && (
        <p role="alert" className="page-error">
          {error}
        </p>
      )}
      <div className="form-actions">
        <button type="submit" className="button button-primary" disabled={sending}>
          {t('auth.next')}
        </button>
      </div>
    </form>
  )
}
