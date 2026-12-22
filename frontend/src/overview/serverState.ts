import type { ServerStanding } from '../api/client'
import { levelOf } from '../common/level'

/** How a server stands, the most urgent first. */
export type ServerState = 'high' | 'lower' | 'none' | 'unknown'
export const SERVER_STATES: readonly ServerState[] = ['high', 'lower', 'none', 'unknown']

/** A server never judged, or not reached last time, is not told as one with nothing to fix (CHK-04). */
export function serverState(server: ServerStanding): ServerState {
  if (server.unreachable || !server.judged_at) return 'unknown'
  if (server.to_fix === 0) return 'none'
  return levelOf(server) === 'high' ? 'high' : 'lower'
}
