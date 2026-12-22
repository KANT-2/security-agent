import { useTranslation } from 'react-i18next'
import type { ScanActivity } from '../api/client'
import { formatTime } from './resultText'
import { failureWords } from '../common/failureWords'

/** What the scheduled scan does, in one line above the main conversation (WEB-02, OPS-01). */
export function MainActivity({ activity }: { activity: ScanActivity }) {
  const { t, i18n } = useTranslation()
  const time = (value: string) => formatTime(value, i18n.language)
  const parts = [
    activity.interval_hours === null
      ? t('main.activity.off')
      : activity.paused
        ? t('main.activity.paused')
        : t('main.activity.every', { hours: activity.interval_hours }),
    t('main.activity.servers', { count: activity.servers }),
  ]
  if (!activity.receiving && !activity.paused) parts.push(t('main.activity.notReceiving'))
  if (activity.running) parts.push(t('main.activity.running'))
  else if (activity.interval_hours !== null && !activity.paused)
    parts.push(activity.next_at ? t('main.activity.next', { time: time(activity.next_at) }) : t('main.activity.soon'))
  if (activity.last_ended_at) {
    parts.push(
      activity.last_failure
        ? t('main.activity.lastFailed', { time: time(activity.last_ended_at), reason: failureWords(activity.last_failure) })
        : t('main.activity.last', { time: time(activity.last_ended_at) }),
    )
  } else if (!activity.last_started_at) {
    parts.push(t('main.activity.never'))
  }
  return (
    <p className="main-activity" aria-label={t('main.activity.label')}>
      {parts.join(' · ')}
    </p>
  )
}
