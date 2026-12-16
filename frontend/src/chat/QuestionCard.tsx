import { CircleCheck, MessageCircleQuestionMark } from 'lucide-react'
import { type FormEvent, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { QuestionRequest } from '../api/events'

interface Props {
  request: QuestionRequest
  answer: string[] | 'pending' | 'skipped'
  onAnswer: (values: string[]) => void
}

const OTHER = '\u0000other'

/** A question the agent asks, with its choices and room for an answer of the user's own. */
export function QuestionCard({ request, answer, onAnswer }: Props) {
  const { t } = useTranslation()
  const name = useId()
  const title = useId()
  const [chosen, setChosen] = useState<string[]>([])
  const [other, setOther] = useState('')
  const multiple = request.multi_select ?? false

  function choose(value: string, checked: boolean) {
    if (!multiple) setChosen([value])
    else setChosen((current) => (checked ? [...current, value] : current.filter((v) => v !== value)))
  }

  const values = chosen.flatMap((value) => (value === OTHER ? (other.trim() ? [other.trim()] : []) : [value]))
  const ready = values.length > 0 && !(chosen.includes(OTHER) && !other.trim())

  function submit(event: FormEvent) {
    event.preventDefault()
    if (ready) onAnswer(values)
  }

  const head = (settled: boolean, note?: string) => (
    <header className="ask-head">
      <span className="ask-icon" aria-hidden="true">
        {settled ? <CircleCheck size={18} /> : <MessageCircleQuestionMark size={18} />}
      </span>
      <div className="ask-title">
        {request.header && <span className="ask-tag">{request.header}</span>}
        <h3 id={title}>{request.question}</h3>
        {note && <p>{note}</p>}
      </div>
    </header>
  )

  if (answer !== 'pending') {
    return (
      <section className="ask ask-settled" aria-labelledby={title}>
        {head(true)}
        <p className="ask-answer">
          {answer === 'skipped' ? t('question.skipped') : t('question.answer', { answer: answer.join(', ') })}
        </p>
      </section>
    )
  }

  const type = multiple ? 'checkbox' : 'radio'
  return (
    <form className="ask" aria-labelledby={title} onSubmit={submit}>
      {head(false, multiple ? t('question.multiple') : undefined)}
      <div className="options" role="group" aria-labelledby={title}>
        {request.options.map((option) => (
          <label key={option.label} className="option">
            <input
              type={type}
              name={name}
              checked={chosen.includes(option.label)}
              onChange={(e) => choose(option.label, e.target.checked)}
            />
            <span className="option-text">
              <span className="option-label">{option.label}</span>
              {option.description && <span className="option-description">{option.description}</span>}
            </span>
          </label>
        ))}
        <div className="option option-other">
          <label>
            <input type={type} name={name} checked={chosen.includes(OTHER)} onChange={(e) => choose(OTHER, e.target.checked)} />
            <span className="option-label">{t('question.other')}</span>
          </label>
          <input
            className="option-other-input"
            aria-label={t('question.otherAnswer')}
            value={other}
            onChange={(e) => {
              setOther(e.target.value)
              if (!chosen.includes(OTHER)) choose(OTHER, true)
            }}
          />
        </div>
      </div>
      <footer className="ask-actions">
        <button type="submit" className="button button-primary" disabled={!ready}>
          {t('question.submit')}
        </button>
      </footer>
    </form>
  )
}
