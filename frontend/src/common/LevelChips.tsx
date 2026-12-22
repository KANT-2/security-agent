import { useTranslation } from 'react-i18next'
import type { Severity } from '../api/client'
import { Chips } from './Chips'
import { type Level, levelOf, LEVELS } from './level'

interface Props {
  items: { malicious?: boolean; severity: Severity | null }[]
  value: Level | 'all'
  onChange: (value: Level | 'all') => void
}

/** Narrows a list of what to fix down by severity. */
export function LevelChips({ items, value, onChange }: Props) {
  const { t } = useTranslation()
  const options = [
    { key: 'all' as const, label: t('list.all'), count: items.length },
    ...LEVELS.map((key) => ({ key, label: t(`list.level.${key}`), count: items.filter((item) => levelOf(item) === key).length })),
  ]
  return <Chips label={t('severity.title')} options={options} value={value} onChange={onChange} />
}
