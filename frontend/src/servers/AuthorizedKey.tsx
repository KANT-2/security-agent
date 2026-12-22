import { useTranslation } from 'react-i18next'
import { authorizeCommand } from './authorizeCommand'
import { CopyText } from './CopyText'

/**
 * The public line of the key the agent made for the server, and the command that authorizes it
 * (#115). The private key never reaches the browser (WEB-01).
 */
export function AuthorizedKey({ user, line }: { user: string; line: string }) {
  const { t } = useTranslation()
  const command = authorizeCommand(user, line)
  return (
    <section className="server-setting" aria-label={t('servers.key.title')}>
      <h3>{t('servers.key.title')}</h3>
      <p className="page-note">{t('servers.key.lead')}</p>
      <dl className="server-key-values">
        <dt>{t('servers.key.line')}</dt>
        <dd>
          <code>{line}</code>
          <CopyText text={line} label={t('servers.key.copyLine')} />
        </dd>
        {command && (
          <>
            <dt>{t('servers.key.command')}</dt>
            <dd>
              <code>{command}</code>
              <CopyText text={command} label={t('servers.key.copyCommand')} />
            </dd>
          </>
        )}
      </dl>
    </section>
  )
}
