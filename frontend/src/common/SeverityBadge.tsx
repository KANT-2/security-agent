import { useTranslation } from 'react-i18next'
import type { Severity } from '../api/client'
import { levelOf } from './level'

/** How severe something to fix is, as a filled badge at the start of its row. In words too. */
export function SeverityBadge({ severity, malicious = false }: { severity: Severity | null; malicious?: boolean }) {
  const { t } = useTranslation()
  const words = malicious ? t('list.malicious') : severity ? t(`severity.${severity}`) : t('list.level.unrated')
  return <span className={`badge badge-${levelOf({ malicious, severity })}`}>{words}</span>
}
