import { useQueryClient } from '@tanstack/react-query'
import { CircleAlert, PenLine, RotateCcw } from 'lucide-react'
import { type FormEvent, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type ClassificationSummary, type DecisionSummary, postEmpty, postJson, type Triage } from '../api/client'
import { answeredByCode, TRIAGES } from './labels'

/** What an administrator's decision came to, said once for the whole page. */
export type Notice = { text: string; focus: boolean } | null

/** Whether a note has a character that prints and is not a space, as the API checks it. */
const WORDS = /[^\s\p{C}\p{Z}]/u

/**
 * Setting the answer of a vulnerability and having it asked again: an administrator's decisions,
 * saved through the classifications API and never by the model (SRV-04, AGT-04). Malicious package
 * records take neither (AGT-05). A vulnerability no kept event holds can only be asked again: the
 * API refuses an answer for it. The note is only sent; the API never gives it back (SEC-04).
 *
 * What a decision came to is said by the page (`onNotice`), not here: asking again can take the
 * row off the list, and this with it. Only a refusal is said here, where the row stays.
 */
export function ClassificationControls({ row, onNotice }: { row: ClassificationSummary; onNotice: (notice: Notice) => void }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const id = row.advisory_id
  // A pick holds only over the row it was made on: once the row changes (an answer is set or
  // withdrawn, here or elsewhere), the pick is dropped and the answer that stands is picked again,
  // even if the row later comes back to what it was.
  const standing = row.status === 'decided' ? (row.triage ?? null) : null
  const against = `${row.status} ${row.triage ?? ''}`
  const [picked, setPicked] = useState<Triage | null>(null)
  const [pickedFor, setPickedFor] = useState(against)
  if (pickedFor !== against) {
    setPickedFor(against)
    setPicked(null)
  }
  const chosen = picked ?? standing
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState<'decide' | 'ask' | null>(null)
  const [failure, setFailure] = useState<string | null>(null)
  const name = useId()
  const decideTitle = useId()
  const noteId = useId()
  const hintId = useId()
  const askTitle = useId()

  if (answeredByCode(row)) return <p className="server-key-lead classification-controls">{t('classifications.byCodeNote')}</p>
  const decidable = row.category != null

  async function decide(event: FormEvent) {
    event.preventDefault()
    if (!chosen || busy) return
    // A note with no words is left out: the API refuses one (12/18 decision 17).
    const reason = WORDS.test(note) ? note.trim() : ''
    setBusy('decide')
    setFailure(null)
    onNotice(null)
    try {
      await postJson<DecisionSummary>(
        `/api/classifications/${encodeURIComponent(id)}/decision`,
        reason ? { triage: chosen, note: reason } : { triage: chosen },
      )
      setNote('')
      onNotice({ text: t('classifications.decided', { id, answer: t(`classifications.triage.${chosen}`) }), focus: false })
      // Refreshes the list and every open detail.
      await client.invalidateQueries({ queryKey: ['classifications'] })
    } catch (e) {
      setFailure(t('classifications.decideFailed', { reason: e instanceof Error ? e.message : String(e) }))
    } finally {
      setBusy(null)
    }
  }

  async function askAgain() {
    if (!window.confirm(t('classifications.confirmAskAgain', { id }))) return
    setBusy('ask')
    setFailure(null)
    onNotice(null)
    try {
      await postEmpty(`/api/classifications/${encodeURIComponent(id)}/ask-again`)
      // The administrator's answer is withdrawn with it (12/18 decision 14).
      const said = t('classifications.askedAgain', { id })
      onNotice({ text: said, focus: false })
      // The list first. Its details are read again only if it still has the row: one that has left
      // is not shown, and the API answers 404 for it when no kept event holds it. A row listed only
      // for the withdrawn answer leaves, and this with it, so the page's line takes the focus then.
      await client.invalidateQueries({ queryKey: ['classifications'], exact: true })
      const listed = client.getQueryData<ClassificationSummary[]>(['classifications'])
      if (listed?.some((other) => other.advisory_id === id)) await client.invalidateQueries({ queryKey: ['classifications', id] })
      else onNotice({ text: said, focus: true })
    } catch (e) {
      setFailure(t('classifications.askAgainFailed', { reason: e instanceof Error ? e.message : String(e) }))
    } finally {
      setBusy(null)
    }
  }

  return (
    <div className="classification-controls">
      {decidable ? (
        <form aria-labelledby={decideTitle} onSubmit={(event) => void decide(event)}>
          <h3 id={decideTitle} className="classification-subtitle">
            <PenLine size={15} aria-hidden="true" />
            {t('classifications.decideTitle')}
          </h3>
          <div className="options classification-options" role="group" aria-labelledby={decideTitle}>
            {TRIAGES.map((triage) => (
              <label key={triage} className="option">
                <input
                  type="radio"
                  name={name}
                  value={triage}
                  checked={chosen === triage}
                  disabled={busy !== null}
                  onChange={() => setPicked(triage)}
                />
                <span className="option-text">
                  <span className="option-label">{t(`classifications.triage.${triage}`)}</span>
                  <span className="option-description">{t(`classifications.triageMeanings.${triage}`)}</span>
                </span>
              </label>
            ))}
          </div>
          <div className="field classification-note">
            <label htmlFor={noteId}>{t('classifications.note')}</label>
            <textarea
              id={noteId}
              rows={2}
              value={note}
              aria-describedby={hintId}
              disabled={busy !== null}
              onChange={(event) => setNote(event.target.value)}
            />
            <p id={hintId} className="field-hint">
              {t('classifications.noteHint')}
            </p>
          </div>
          <div className="form-actions">
            <button type="submit" className="button button-primary" disabled={!chosen || busy !== null}>
              {busy === 'decide' ? t('classifications.deciding') : t('classifications.decide')}
            </button>
          </div>
        </form>
      ) : (
        <p className="server-key-lead">{t('classifications.noEvent')}</p>
      )}
      <section aria-labelledby={askTitle} className="classification-ask-again">
        <h3 id={askTitle} className="classification-subtitle">
          <RotateCcw size={15} aria-hidden="true" />
          {t('classifications.askAgainTitle')}
        </h3>
        <p className="server-key-lead">{t('classifications.askAgainLead')}</p>
        <div className="form-actions">
          <button type="button" className="button" disabled={busy !== null} onClick={() => void askAgain()}>
            {busy === 'ask' ? t('classifications.askingAgain') : t('classifications.askAgain')}
          </button>
        </div>
      </section>
      {failure && (
        <p role="alert" className="ask-error classification-outcome">
          <CircleAlert size={15} aria-hidden="true" />
          <span>{failure}</span>
        </p>
      )}
    </div>
  )
}
