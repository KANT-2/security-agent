import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type NewConversation, postJson } from '../api/client'

/** Makes a remediation conversation for a server and opens it (REM-01). */
export function useWorkConversation(server: string) {
  const { t } = useTranslation()
  const [starting, setStarting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function start() {
    setStarting(true)
    setError(null)
    try {
      const { id } = await postJson<NewConversation>('/api/chat/work', { server })
      window.location.hash = `#/c/${id}`
    } catch (e) {
      setError(t('servers.work.startFailed', { reason: e instanceof Error ? e.message : String(e) }))
      setStarting(false)
    }
  }

  return { start, starting, error }
}
