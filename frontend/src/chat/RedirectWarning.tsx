import { TriangleAlert } from 'lucide-react'
import { useTranslation } from 'react-i18next'

/** The address as a browser reads it, or null if it is not a web address a link may open. */
function webAddress(to: string): URL | null {
  try {
    const url = new URL(to)
    return url.protocol === 'http:' || url.protocol === 'https:' ? url : null
  } catch {
    return null
  }
}

interface Props {
  to: string
  onBack: () => void
}

/**
 * The warning before going to an address a model wrote (#133). Nothing is loaded from it until
 * the user chooses to go: the address may carry what the model knows. The host is shown on its
 * own, as the browser reads it (letters of other scripts become `xn--`), so a look-alike stands
 * out. The site is not told where the user came from.
 */
export function RedirectWarning({ to, onBack }: Props) {
  const { t } = useTranslation()
  const url = webAddress(to)
  return (
    <div className="page redirect-warning">
      <h1>
        <TriangleAlert size={22} aria-hidden="true" /> {t('redirect.title')}
      </h1>
      <p className="page-lead">{t('redirect.lead')}</p>
      {url ? (
        <>
          <p className="redirect-host">{url.host}</p>
          <p className="redirect-address">{url.href}</p>
        </>
      ) : (
        <>
          <p className="page-error">{t('redirect.invalid')}</p>
          <p className="redirect-address">{to}</p>
        </>
      )}
      <div className="redirect-actions">
        {url && (
          <a className="button button-primary" href={url.href} rel="noopener noreferrer">
            {t('redirect.go')}
          </a>
        )}
        <button type="button" className="button button-quiet" onClick={onBack}>
          {t('redirect.back')}
        </button>
      </div>
    </div>
  )
}
