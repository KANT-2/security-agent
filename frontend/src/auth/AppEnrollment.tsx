import { type FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { EnrollmentInfo } from '../api/client'
import { QrCode } from './QrCode'
import { asError } from '../common/asError'
import { Problem } from '../common/Problem'

interface Props {
  enrollment: EnrollmentInfo
  /** Send the app's first code. Rejects with a message to show. */
  onConfirm: (code: string) => Promise<void>
  /** Make a new secret, as after 15 minutes the server no longer takes this one. */
  onRestart: () => void
}

/**
 * Adding the authenticator app: the QR code for apps such as Google Authenticator, the same
 * secret to type in instead, then the app's first code to show it works (WEB-01).
 */
export function AppEnrollment({ enrollment, onConfirm, onRestart }: Props) {
  const { t } = useTranslation()
  const [code, setCode] = useState('')
  const [sending, setSending] = useState(false)
  const [error, setError] = useState<Error | null>(null)

  async function submit(event: FormEvent) {
    event.preventDefault()
    setSending(true)
    setError(null)
    try {
      await onConfirm(code.trim())
    } catch (e) {
      setError(asError(e))
      setCode('')
    } finally {
      setSending(false)
    }
  }

  return (
    <section className="auth-step" aria-labelledby="enroll-title">
      <h2 id="enroll-title">{t('auth.enroll.title')}</h2>
      <ol className="auth-steps">
        <li>{t('auth.enroll.install')}</li>
        <li>{t('auth.enroll.scan')}</li>
        <li>{t('auth.enroll.enter')}</li>
      </ol>
      <div className="enroll">
        <QrCode rows={enrollment.qr} label={t('auth.enroll.qr')} />
        <div className="enroll-secret">
          <p className="field-hint">{t('auth.enroll.typeInstead')}</p>
          <code className="secret">{grouped(enrollment.secret)}</code>
        </div>
      </div>
      <form className="auth-form" onSubmit={submit}>
        <div className="field">
          <label htmlFor="enroll-code">{t('auth.enroll.code')}</label>
          <input
            id="enroll-code"
            value={code}
            onChange={(event) => setCode(event.target.value)}
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9 ]{6,7}"
            required
          />
        </div>
        {error && (
          <Problem title={error.message} />
        )}
        <div className="form-actions">
          <button type="submit" className="button button-primary" disabled={sending}>
            {t('auth.enroll.confirm')}
          </button>
          <button type="button" className="button button-quiet" disabled={sending} onClick={onRestart}>
            {t('auth.enroll.restart')}
          </button>
        </div>
      </form>
    </section>
  )
}

/** The secret in groups of four, easier to type. Apps ignore the spaces. */
function grouped(secret: string) {
  return secret.match(/.{1,4}/g)?.join(' ') ?? secret
}
