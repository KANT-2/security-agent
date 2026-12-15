import { Brain, Check, ChevronDown } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { ModelSummary } from '../api/client'
import { effortLabel } from './modelChoice'
import { useMenu } from './useMenu'

interface Props {
  model: ModelSummary | undefined
  value: string | null
  onChange: (effort: string | null) => void
}

/**
 * How much the model reasons before it answers, among the levels it takes (MDL-01). Nothing is
 * sent until the user picks a level, so the provider's default applies.
 */
export function EffortPicker({ model, value, onChange }: Props) {
  const { t } = useTranslation()
  const menu = useMenu()
  if (!model || model.efforts.length === 0) return null

  const fallback = model.default_effort
  const current = value ?? fallback
  const choices: { level: string | null; label: string }[] = [
    ...(fallback === null ? [{ level: null, label: t('effort.default') }] : []),
    ...model.efforts.map((level) => ({ level, label: effortLabel(level) })),
  ]
  const shown = current === null ? t('effort.default') : effortLabel(current)

  return (
    <div className="model-picker" ref={menu.root} onKeyDown={menu.keyDown}>
      <button
        ref={menu.button}
        type="button"
        className="model-button"
        aria-haspopup="menu"
        aria-expanded={menu.open}
        aria-label={t('effort.buttonLabel', { level: shown })}
        onClick={menu.toggle}
      >
        <Brain size={15} aria-hidden="true" />
        {t('effort.button', { level: shown })}
        <ChevronDown size={14} aria-hidden="true" />
      </button>
      {menu.open && (
        <div
          className={`model-menu effort-menu${menu.placement.below ? ' model-menu-below' : ''}`}
          style={{ maxHeight: menu.placement.maxHeight }}
          role="menu"
          aria-label={t('effort.menu')}
        >
          <p className="effort-note">{t('effort.note')}</p>
          {choices.map(({ level, label }) => {
            const checked = level === current
            const usual = level !== null && level === fallback
            return (
              <button
                key={level ?? 'default'}
                type="button"
                role="menuitemradio"
                aria-checked={checked}
                aria-label={usual ? t('effort.defaultLevel', { level: label }) : label}
                className="model-option"
                onClick={() => {
                  onChange(level)
                  menu.close()
                }}
              >
                <span className="model-option-name effort-name">{label}</span>
                {usual && (
                  <span className="effort-default" aria-hidden="true">
                    {t('effort.default')}
                  </span>
                )}
                {level === null && <span className="effort-hint">{t('effort.providerDefault')}</span>}
                {checked && <Check className="model-option-check" size={16} aria-hidden="true" />}
              </button>
            )
          })}
        </div>
      )}
    </div>
  )
}
