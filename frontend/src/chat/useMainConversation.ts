import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect } from 'react'
import { ApiError, getJson, type MainConversationInfo } from '../api/client'

const SEEN = 'vuln-agent.main-seen'

/** The latest result the user has seen in the main conversation, kept in this browser. */
export function seenResult(): number {
  return Number(localStorage.getItem(SEEN) ?? 0) || 0
}

export function markSeen(result: number | null | undefined) {
  if (result && result > seenResult()) localStorage.setItem(SEEN, String(result))
}

/**
 * The user's main conversation, where scheduled scans post results (WEB-02), and what the
 * scheduled scan does. The server tells an open page when either changes, so new results show
 * without reloading. None until there is a user for the page (404).
 */
export function useMainConversation() {
  const queryClient = useQueryClient()
  const main = useQuery({
    queryKey: ['main'],
    queryFn: async () => {
      try {
        return await getJson<MainConversationInfo>('/api/chat/main')
      } catch (e) {
        if (e instanceof ApiError && e.status === 404) return null
        throw e
      }
    },
  })
  const present = !!main.data
  useEffect(() => {
    if (!present || typeof EventSource === 'undefined') return
    const source = new EventSource('/api/chat/main/events')
    source.addEventListener('main', (event) => {
      queryClient.setQueryData(['main'], JSON.parse((event as MessageEvent<string>).data) as MainConversationInfo)
    })
    return () => source.close()
  }, [present, queryClient])
  return main.data ?? null
}
