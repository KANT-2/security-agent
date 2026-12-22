import { useTranslation } from 'react-i18next'
import type { RunbookView } from '../api/client'
import { Fold } from '../chat/Fold'
import { fixLink } from '../chat/useRoute'

/** More servers than this are folded. */
const FOLD_AFTER = 5

interface Props {
  advisory: string
  others: RunbookView['others']
  notKnown: RunbookView['not_known']
}

/** Where else the vulnerability is, and where nobody knows: not judged is not safe (CHK-04, #209). */
export function OtherServers({ advisory, others, notKnown }: Props) {
  const { t } = useTranslation()
  const affected = others.map((other) => (
    <li key={other.server}>
      <a href={fixLink(other.server, advisory)}>{other.server}</a> <code>{other.packages.join(', ')}</code>
      {!other.fixable && ' '}
      {!other.fixable && <span className="runbook-tag">{t('runbook.noFix')}</span>}
      {other.suppressed && ' '}
      {other.suppressed && <span className="runbook-tag">{t('runbook.suppressed')}</span>}
    </li>
  ))
  const unknown = notKnown.map((server) => (
    <li key={server.subject}>
      {server.subject}: {t(`unknownReasons.${server.reason}`)}
    </li>
  ))
  return (
    <section>
      <h3>{t('runbook.others.title')}</h3>
      {affected.length === 0 && <p className="page-note">{t('runbook.others.none')}</p>}
      <Servers title={t('runbook.others.affected')} items={affected} />
      <Servers title={t('runbook.others.notKnown')} items={unknown} />
    </section>
  )
}

function Servers({ title, items }: { title: string; items: React.ReactNode[] }) {
  if (items.length === 0) return null
  const list = () => <ul className="runbook-notes">{items}</ul>
  if (items.length > FOLD_AFTER) return <Fold label={`${title} ${items.length}`}>{list}</Fold>
  return (
    <>
      <h4>{title}</h4>
      {list()}
    </>
  )
}
