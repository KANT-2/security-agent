import type { HistoryScan, HistorySuppression, ServerHistory } from '../api/client'

export type HistoryEntry =
  | { kind: 'scan'; at: string; scan: HistoryScan }
  | { kind: 'quiet'; at: string; scans: HistoryScan[] }
  | { kind: 'suppression'; at: string; event: HistorySuppression }

/** A scheduled scan with nothing to tell but that it ran. */
function isQuiet(scan: HistoryScan): boolean {
  return !scan.manual && !scan.failure && !scan.changes?.length && !scan.more
}

/**
 * The parts of a history as one list, newest first. Two or more quiet scans in a row become one
 * entry: a server is scanned eight times a day, and what changed would be lost among them.
 */
export function historyEntries(parts: ServerHistory[]): HistoryEntry[] {
  const all: HistoryEntry[] = parts.flatMap((part) => [
    ...(part.scans ?? []).map((scan) => ({ kind: 'scan' as const, at: scan.at, scan })),
    ...(part.suppressions ?? []).map((event) => ({ kind: 'suppression' as const, at: event.at, event })),
  ])
  all.sort((a, b) => Date.parse(b.at) - Date.parse(a.at))
  const entries: HistoryEntry[] = []
  for (const entry of all) {
    const last = entries.at(-1)
    if (entry.kind !== 'scan' || !isQuiet(entry.scan)) entries.push(entry)
    else if (last?.kind === 'quiet') last.scans.push(entry.scan)
    else if (last?.kind === 'scan' && isQuiet(last.scan)) {
      entries[entries.length - 1] = { kind: 'quiet', at: last.at, scans: [last.scan, entry.scan] }
    } else entries.push(entry)
  }
  return entries
}
