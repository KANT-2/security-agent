import { useTranslation } from 'react-i18next'
import type { HistoryChange, HistoryScan } from '../api/client'
import { Fold } from '../chat/Fold'
import { formatTime } from '../chat/resultText'
import { Verdict } from '../chat/Verdict'

/** More changes than this are folded, as the first scan of a server can have hundreds. */
const FOLD_AFTER = 5

/** One scan: who started it, whether it collected the server again and why, and what it changed. */
export function HistoryScanItem({ scan }: { scan: HistoryScan }) {
  const { t, i18n } = useTranslation()
  const changes = scan.changes ?? []
  const appeared = changes.filter((change) => !change.gone)
  const gone = changes.filter((change) => change.gone)
  return (
    <li className="history-item">
      <p className="history-head">
        <time dateTime={scan.at}>{formatTime(scan.at, i18n.language)}</time>
        <strong>{scan.manual ? t('history.manual') : t('history.scheduled')}</strong>
        {scan.started_by && <span>{scan.started_by}</span>}
        {scan.verdict && <Verdict status={scan.verdict} />}
      </p>
      {!scan.manual && (
        <p className="history-note">
          {t(`history.action.${scan.action ?? 'unrecorded'}`)}
          {scan.reason && ` (${t(`history.reason.${scan.reason}`)})`}
        </p>
      )}
      {scan.failure && <p className="history-note history-failed">{t('history.scanFailed', { failure: scan.failure })}</p>}
      {!scan.ended && <p className="history-note">{t('history.noEnd')}</p>}
      <Changes title={t('history.appeared')} changes={appeared} />
      <Changes title={t('history.gone')} changes={gone} />
      {!!scan.more && <p className="history-note">{t('history.more', { n: scan.more })}</p>}
    </li>
  )
}

function Changes({ title, changes }: { title: string; changes: HistoryChange[] }) {
  if (changes.length === 0) return null
  const list = () => (
    <ul className="result-list">
      {changes.map((change) => (
        <li key={`${change.kind} ${change.name} ${change.package} ${change.location} ${change.reason ?? ''} ${change.status ?? ''}`}>
          <Change change={change} />
        </li>
      ))}
    </ul>
  )
  if (changes.length > FOLD_AFTER) return <Fold label={`${title} ${changes.length}`}>{list}</Fold>
  return (
    <>
      <p className="result-heading">{title}</p>
      {list()}
    </>
  )
}

function Change({ change }: { change: HistoryChange }) {
  const { t } = useTranslation()
  if (change.kind === 'check') {
    return (
      <>
        <code>{change.name}</code> {change.status && <Verdict status={change.status} />}
      </>
    )
  }
  if (change.kind === 'unknown') {
    return (
      <>
        {t('verdict.unknown')}: {change.name}
        {change.reason && ` (${t(`unknownReasons.${change.reason}`)})`}
      </>
    )
  }
  return (
    <>
      {change.kind === 'malicious' && <strong className="history-failed">{t('result.malicious')} </strong>}
      <code>{change.package}</code> {change.name}
      {change.location && <span className="result-where"> {change.location}</span>}
    </>
  )
}
