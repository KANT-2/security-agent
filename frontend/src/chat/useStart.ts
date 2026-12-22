import { useState } from 'react'
import { asError } from '../common/asError'

/** What is typed for a new conversation, put back when the conversation could not be made. */
export function useStart(onStart: (text: string) => Promise<void>) {
  const [draft, setDraft] = useState('')
  const [failed, setFailed] = useState<Error | null>(null)

  async function start(text: string) {
    setFailed(null)
    try {
      await onStart(text)
    } catch (e) {
      setDraft(text)
      setFailed(asError(e))
    }
  }

  return { draft, setDraft, failed, start }
}
