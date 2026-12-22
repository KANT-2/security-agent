import { ArrowUp } from 'lucide-react'
import { type FormEvent, type KeyboardEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { ModelSummary } from '../api/client'
import { EffortPicker } from './EffortPicker'
import { type ModelChoice, withModel } from './modelChoice'
import { ModelPicker } from './ModelPicker'

interface Props {
  models: ModelSummary[] | undefined
  choice: ModelChoice
  onChoice: (choice: ModelChoice) => void
  onSend: (text: string) => void
  /** Why the user cannot send now, or null. */
  blocked: string | null
  busy: boolean
  /** What the box starts with when it keeps its own text. */
  initial?: string
  draft?: string
  onDraft?: (text: string) => void
  /** The box stands alone on an empty page, so it starts taller. */
  centered?: boolean
}

/**
 * Where the user writes and picks the model and its reasoning effort. Enter sends; Shift+Enter, or
 * Enter mid-Hangul, does not. The note below it says where messages go, and that the AI can be
 * wrong.
 */
export function Composer({ models, choice, onChoice, onSend, blocked, busy, initial = '', draft, onDraft, centered = false }: Props) {
  const { t } = useTranslation()
  const [own, setOwn] = useState(initial)
  const text = draft ?? own
  const setText = onDraft ?? setOwn
  const chosen = models?.find((m) => m.id === choice.model)
  const canSend = !blocked && !busy && text.trim() !== ''

  function submit(event?: FormEvent) {
    event?.preventDefault()
    if (!canSend) return
    onSend(text.trim())
    setText('')
  }

  function keyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault()
      submit()
    }
  }

  return (
    <div className="composer-wrap">
      <form className="composer" onSubmit={submit}>
        <textarea
          aria-label={t('composer.message')}
          rows={centered ? 3 : 1}
          value={text}
          placeholder={blocked ?? t('composer.placeholder')}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={keyDown}
        />
        <div className="composer-bar">
          <div className="composer-tools">
            <ModelPicker models={models} value={choice.model} onChange={(id) => onChoice(withModel(choice, id, models))} />
            <EffortPicker model={chosen} value={choice.effort} onChange={(effort) => onChoice({ ...choice, effort })} />
          </div>
          <button type="submit" className="send" aria-label={busy ? t('composer.busy') : t('composer.send')} disabled={!canSend}>
            <ArrowUp size={18} aria-hidden="true" />
          </button>
        </div>
      </form>
      <p className="composer-note">
        <span>{chosen ? t('composer.destination', { destination: chosen.destination }) : t('composer.noModel')}</span>{' '}
        <span>{t('composer.mistakes')}</span>
      </p>
    </div>
  )
}
