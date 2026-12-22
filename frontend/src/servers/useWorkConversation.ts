import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type NewConversation, postJson } from '../api/client'
import { leaveDraft } from '../chat/drafts'
import { asError } from '../common/asError'

/**
 * Makes a remediation conversation for a server and opens it (REM-01). Its first message is
 * written, not sent: about `advisory` if one is open, or else what to fix first.
 */
export function useWorkConversation(server: string, advisory?: string | null) {
  const { t } = useTranslation()
  const [starting, setStarting] = useState(false)
  const [error, setError] = useState<{ title: string; error: Error } | null>(null)

  async function start() {
    setStarting(true)
    setError(null)
    try {
      const { id } = await postJson<NewConversation>('/api/chat/work', { server })
      leaveDraft(id, advisory ? t('chat.workDraft.advisory', { advisory }) : t('chat.workDraft.server'))
      window.location.hash = `#/c/${id}`
    } catch (e) {
      setError({ title: t('servers.work.startFailed'), error: asError(e) })
      setStarting(false)
    }
  }

  return { start, starting, error }
}
