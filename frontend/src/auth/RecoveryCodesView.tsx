import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CopyText } from '../servers/CopyText'

/**
 * The recovery codes, shown only this once. Going on needs the user to say they kept them: the
 * server keeps only their hashes and cannot show them again.
 */
export function RecoveryCodesView({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const { t } = useTranslation()
  const [kept, setKept] = useState(false)
  return (
    <section className="auth-step" aria-labelledby="recovery-title">
      <h2 id="recovery-title">{t('auth.recovery.title')}</h2>
      <p className="page-note">{t('auth.recovery.lead')}</p>
      <div className="recovery">
        <ol className="recovery-codes">
          {codes.map((code) => (
            <li key={code}>
              <code>{code}</code>
            </li>
          ))}
        </ol>
        <CopyText text={codes.join('\n')} label={t('auth.recovery.copy')} />
      </div>
      <label className="auth-check">
        <input type="checkbox" checked={kept} onChange={(event) => setKept(event.target.checked)} />
        {t('auth.recovery.kept')}
      </label>
      <div className="form-actions">
        <button type="button" className="button button-primary" disabled={!kept} onClick={onDone}>
          {t('auth.recovery.next')}
        </button>
      </div>
    </section>
  )
}
