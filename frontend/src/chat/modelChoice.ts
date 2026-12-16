import type { ModelSummary } from '../api/client'
import i18n from '../i18n/i18n'

/** The model the user picked, and its reasoning effort level. A null effort is the model's default. */
export interface ModelChoice {
  model: string
  effort: string | null
}

export const NO_CHOICE: ModelChoice = { model: '', effort: null }

const STORAGE_KEY = 'vuln-agent.model-choice'

/**
 * The choice the user made last time, from this browser. The first visit has none (MDL-01): only a
 * model the user picked is ever picked again.
 */
export function loadChoice(): ModelChoice {
  try {
    const stored: unknown = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? 'null')
    if (stored && typeof stored === 'object' && 'model' in stored && typeof stored.model === 'string') {
      const effort = 'effort' in stored && typeof stored.effort === 'string' ? stored.effort : null
      return { model: stored.model, effort }
    }
  } catch {
    // Storage may be off or hold something else; then nothing is picked.
  }
  return NO_CHOICE
}

export function saveChoice(choice: ModelChoice): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(choice))
  } catch {
    // Without storage the choice lasts only while the page is open.
  }
}

/**
 * The choice as it can be used now. A model that is no longer offered counts as not picked, and an
 * effort level the model does not take as its default. Until the list arrives, nothing is usable.
 */
export function usableChoice(choice: ModelChoice, models: ModelSummary[] | undefined): ModelChoice {
  const model = models?.find((m) => m.id === choice.model)
  if (!model?.available) return NO_CHOICE
  return { model: model.id, effort: choice.effort !== null && model.efforts.includes(choice.effort) ? choice.effort : null }
}

/** A reasoning effort level in the words of the screen. A level the screen does not know shows as is. */
export function effortLabel(level: string): string {
  const labels: Record<string, string> = i18n.t('effort.levels', { returnObjects: true })
  return labels[level] ?? level
}

/** Switch to another model, keeping the effort level if the new model takes it. */
export function withModel(choice: ModelChoice, id: string, models: ModelSummary[] | undefined): ModelChoice {
  const next = models?.find((model) => model.id === id)
  const keep = choice.effort !== null && next?.efforts.includes(choice.effort)
  return { model: id, effort: keep ? choice.effort : null }
}
