import { postJson } from '../api/client'
import type { Decision } from '../chat/conversation'

/**
 * Saves an administrator's decision on a version of a check, through the check API and never
 * through the model (SRV-04). Throws what the server refused.
 */
export async function decideCheck(check: string, version: number, decision: Decision): Promise<void> {
  const base = `/api/checks/${encodeURIComponent(check)}/${version}`
  if (decision.kind === 'dismissed') await postJson(`${base}/dismiss`)
  else await postJson(`${base}/activate`, decision.kind === 'server' ? { server: decision.server } : {})
}
