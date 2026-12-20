import type { TFunction } from 'i18next'
import { Download } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CopyText } from '../servers/CopyText'
import { downloadText } from './downloadText'

/**
 * The recovery codes, shown only this once. Going on needs the user to say they kept them: the
 * server keeps only their hashes and cannot show them again. They can be copied or saved as a
 * text file.
 */
export function RecoveryCodesView({ login, codes, onDone }: { login: string; codes: string[]; onDone: () => void }) {
  const { t } = useTranslation()
  const [kept, setKept] = useState(false)
  // Setting up again replaces the codes, so the file says when these were made.
  const [madeAt] = useState(() => new Date())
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
      <div className="recovery-file">
        <button
          type="button"
          className="button button-with-icon"
          onClick={() => downloadText(recoveryFileName(login), recoveryFile(t, login, codes, madeAt))}
        >
          <Download size={15} aria-hidden="true" />
          {t('auth.recovery.download')}
        </button>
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

/** The file's name. Logins are already safe in one, but anything else becomes a hyphen. */
function recoveryFileName(login: string): string {
  return `vuln-agent-recovery-codes-${login.replace(/[^a-z0-9._-]/gi, '-')}.txt`
}

/** What the file says: whose codes they are, when they were made, how to use them, then one per line. */
function recoveryFile(t: TFunction, login: string, codes: string[], madeAt: Date): string {
  return [
    t('auth.recovery.file.title'),
    t('auth.recovery.file.login', { login }),
    t('auth.recovery.file.made', { time: localTime(madeAt) }),
    '',
    t('auth.recovery.file.use'),
    t('auth.recovery.file.keep'),
    '',
    ...codes,
    '',
  ].join('\n')
}

/** The time on this computer as 2026-12-20 14:03, which reads the same in any language. */
function localTime(date: Date): string {
  const two = (value: number) => String(value).padStart(2, '0')
  return (
    `${date.getFullYear()}-${two(date.getMonth() + 1)}-${two(date.getDate())}` +
    ` ${two(date.getHours())}:${two(date.getMinutes())}`
  )
}
