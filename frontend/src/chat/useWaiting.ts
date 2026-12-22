import { useQuery } from '@tanstack/react-query'
import { type DraftSummary, getJson, type UserSummary } from '../api/client'
import { DRAFTS } from '../checks/checkLists'

const EVERY = 60_000

/**
 * How many things wait for an administrator: sign-ups to approve and drafts of checks to decide
 * on (WEB-01, SRV-04). Kept where the pages keep their lists, so a decision there counts at once.
 * A list that cannot be read counts nothing here; its page says why.
 */
export function useWaiting(enabled: boolean) {
  const options = { enabled, refetchInterval: EVERY, staleTime: EVERY / 2 }
  const users = useQuery({ queryKey: ['users'], queryFn: () => getJson<UserSummary[]>('/api/users'), ...options })
  const drafts = useQuery({ queryKey: DRAFTS, queryFn: () => getJson<DraftSummary[]>('/api/checks/drafts'), ...options })
  return {
    users: users.data?.filter((user) => user.status === 'pending').length ?? 0,
    checks: drafts.data?.length ?? 0,
  }
}
