import i18n from '../i18n/i18n'

/** "23초" or "2분 5초". */
export function duration(seconds: number): string {
  if (seconds < 60) return i18n.t('turn.seconds', { seconds })
  return i18n.t('turn.minutes', { minutes: Math.floor(seconds / 60), seconds: seconds % 60 })
}
