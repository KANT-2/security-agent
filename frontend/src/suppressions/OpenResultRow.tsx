import { ChevronRight } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { OpenResultSummary } from '../api/client'
import { SuppressForm } from './SuppressForm'

interface Props {
  result: OpenResultSummary
  onDecided: (notice: string) => void
}

/** One result that is still there and where, and once opened the form to hide it. */
export function OpenResultRow({ result, onDecided }: Props) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const { kind, target, malicious, packages, servers } = result
  return (
    <li className="server-row" aria-label={target}>
      <div className="server-head">
        <div className="server-id">
          <code className="server-name">{target}</code>
          <span className="server-target">{t(malicious ? 'suppressions.kind.malicious' : `suppressions.kind.${kind}`)}</span>
        </div>
      </div>
      <dl className="classification-facts">
        {packages.length > 0 && (
          <div>
            <dt>{t('suppressions.open.packages')}</dt>
            <dd>{packages.join(', ')}</dd>
          </div>
        )}
        <div>
          <dt>{t('suppressions.servers')}</dt>
          <dd>{servers.join(', ')}</dd>
        </div>
      </dl>
      <details className="server-key" onToggle={(event) => setOpen(event.currentTarget.open)}>
        <summary>
          <ChevronRight size={15} className="ask-chevron" aria-hidden="true" />
          {t('suppressions.open.suppress')}
        </summary>
        {open && <SuppressForm result={result} onDecided={onDecided} />}
      </details>
    </li>
  )
}
