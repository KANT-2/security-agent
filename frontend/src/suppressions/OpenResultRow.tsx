import { ChevronRight } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { OpenResultSummary } from '../api/client'
import { SeverityTag } from '../chat/SeverityTag'
import { someNames } from '../common/someNames'
import { LowerForm } from './LowerForm'
import { SuppressForm } from './SuppressForm'

interface Props {
  result: OpenResultSummary
  onDecided: (notice: string) => void
}

/** One result that is still there and where, and once opened the forms to hide it or lower its severity. */
export function OpenResultRow({ result, onDecided }: Props) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [lowering, setLowering] = useState(false)
  const { kind, target, malicious, packages, servers, severity, lowerable } = result
  return (
    <li className="server-row" aria-label={target}>
      <div className="server-head">
        <div className="server-id">
          <code className="server-name">{target}</code>
          <span className="server-target">{t(malicious ? 'suppressions.kind.malicious' : `suppressions.kind.${kind}`)}</span>
        </div>
      </div>
      <dl className="classification-facts">
        {kind === 'advisory' && !malicious && (
          <div>
            <dt>{t('severity.title')}</dt>
            <dd>
              <SeverityTag severity={severity} />
            </dd>
          </div>
        )}
        {packages.length > 0 && (
          <div>
            <dt>{t('suppressions.open.packages')}</dt>
            <dd>{packages.join(', ')}</dd>
          </div>
        )}
        <div>
          <dt>{t('suppressions.servers')}</dt>
          <dd>{someNames(servers)}</dd>
        </div>
      </dl>
      <details className="server-key" onToggle={(event) => setOpen(event.currentTarget.open)}>
        <summary>
          <ChevronRight size={15} className="ask-chevron" aria-hidden="true" />
          {t('suppressions.open.suppress')}
        </summary>
        {open && <SuppressForm result={result} onDecided={onDecided} />}
      </details>
      {severity && lowerable.length > 0 && (
        <details className="server-key" onToggle={(event) => setLowering(event.currentTarget.open)}>
          <summary>
            <ChevronRight size={15} className="ask-chevron" aria-hidden="true" />
            {t('suppressions.lower.open')}
          </summary>
          {lowering && <LowerForm result={{ ...result, severity }} onDecided={onDecided} />}
        </details>
      )}
    </li>
  )
}
