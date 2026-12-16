import { useQueryClient } from '@tanstack/react-query'
import { Check, ChevronDown } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { ModelSummary } from '../api/client'
import { ProviderIcon } from './ProviderIcon'
import { useMenu } from './useMenu'

interface Props {
  models: ModelSummary[] | undefined
  value: string
  onChange: (id: string) => void
}

/** Models of the configured providers, with their marks. None is picked for the user (MDL-01). */
export function ModelPicker({ models, value, onChange }: Props) {
  const { t, i18n } = useTranslation()
  const menu = useMenu()
  const client = useQueryClient()
  const chosen = models?.find((model) => model.id === value)
  // Descriptions and provider names that need words are the screen's; brand names come as they are.
  // Model IDs hold '.' and ':', which i18next reads as separators, so their words are read as stored.
  const descriptions: Record<string, string> =
    i18n.getResource(i18n.resolvedLanguage ?? 'ko', 'translation', 'model.descriptions') ?? {}
  const providers: Record<string, string> = t('model.providers', { returnObjects: true })

  const groups = group(models ?? [], providers)
  return (
    <div className="model-picker" ref={menu.root} onKeyDown={menu.keyDown}>
      <button
        ref={menu.button}
        type="button"
        className="model-button"
        aria-haspopup="menu"
        aria-expanded={menu.open}
        onClick={() => {
          if (!menu.open) void client.refetchQueries({ queryKey: ['models'] }, { cancelRefetch: false })
          menu.toggle()
        }}
      >
        {chosen ? (
          <>
            <ProviderIcon provider={chosen.provider} size={16} />
            {chosen.name}
          </>
        ) : (
          t('model.pick')
        )}
        <ChevronDown size={14} aria-hidden="true" />
      </button>
      {menu.open && (
        <div
          className={`model-menu${menu.placement.below ? ' model-menu-below' : ''}`}
          style={{ maxHeight: menu.placement.maxHeight }}
          role="menu"
          aria-label={t('model.menu')}
        >
          {groups.map(({ provider, label, models: inGroup }) => (
            <div key={provider} role="group" aria-label={label} className="model-group">
              <p className="model-group-label" aria-hidden="true">
                <ProviderIcon provider={provider} mark="provider" size={14} />
                {label}
              </p>
              {inGroup.map((model) => (
                <button
                  key={model.id}
                  type="button"
                  role="menuitemradio"
                  aria-checked={model.id === value}
                  disabled={!model.available}
                  className="model-option"
                  onClick={() => {
                    onChange(model.id)
                    menu.close()
                  }}
                >
                  <ProviderIcon provider={model.provider} />
                  <span className="model-option-text">
                    <span className="model-option-name">{model.name}</span>
                    {!model.available ? (
                      <span className="model-option-description">
                        {model.available === null ? t('model.unverified') : t('model.unavailable')}
                      </span>
                    ) : descriptions[model.id] && (
                      <span className="model-option-description">{descriptions[model.id]}</span>
                    )}
                  </span>
                  {model.id === value && <Check className="model-option-check" size={16} aria-hidden="true" />}
                </button>
              ))}
            </div>
          ))}
          {models && models.length === 0 && (
            <p className="model-empty">
              {t('model.none')}
            </p>
          )}
          {!models && <p className="model-empty">{t('model.loading')}</p>}
        </div>
      )}
    </div>
  )
}

function group(models: ModelSummary[], providers: Record<string, string>) {
  const groups: { provider: string; label: string; models: ModelSummary[] }[] = []
  for (const model of models) {
    const last = groups.at(-1)
    if (last && last.provider === model.provider) last.models.push(model)
    else groups.push({ provider: model.provider, label: providers[model.provider] ?? model.provider_label, models: [model] })
  }
  return groups
}
