import { queryOptions } from '@tanstack/react-query'
import { getJson, type WorkAccountSummary } from '../api/client'

export function workAccountPath(server: string): string {
  return `/api/servers/${encodeURIComponent(server)}/work-account`
}

/** A server's work account, and whether this administrator has its key open (REM-01). */
export function workAccountQuery(server: string) {
  return queryOptions({
    queryKey: ['work-account', server],
    queryFn: () => getJson<WorkAccountSummary>(workAccountPath(server)),
  })
}
