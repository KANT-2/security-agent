import { CircleAlert } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { CopyText } from '../servers/CopyText'
import { sudoRuleCommand } from '../servers/sudoRuleCommand'
import { sudoRefused } from './sudoRefused'

/** What to do on the server when sudo did not let the work account run a command (REM-01). */
export function SudoNotice({ printed, account }: { printed: string; account: string }) {
  const { t } = useTranslation()
  const why = sudoRefused(printed)
  if (!why) return null
  const command = why === 'refused' ? sudoRuleCommand(account) : null
  return (
    <div className="sudo-notice" role="note">
      <p>
        <CircleAlert size={16} aria-hidden="true" />
        <span>{t(`command.sudo.${why}`, { account })}</span>
      </p>
      {command && (
        <>
          <p>{t('command.sudo.how')}</p>
          <div className="server-key-values">
            <div className="sudo-command">
              <code>{command}</code>
              <CopyText text={command} label={t('servers.key.copyCommand')} />
            </div>
          </div>
          <p className="page-note">{t('servers.work.sudoRisk')}</p>
        </>
      )}
    </div>
  )
}
