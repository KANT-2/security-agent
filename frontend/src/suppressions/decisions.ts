import type { LoweringSummary, SuppressionSummary } from '../api/client'

type Row = SuppressionSummary | LoweringSummary

/** What one administrator decided at once: the same moment, reason, end and servers (AGT-04). */
export interface Decided {
  key: string
  first: Row
  rows: Row[]
}

/** The rows by the decision they came from, the one that ends soonest first. */
export function decisions(rows: Row[]): Decided[] {
  const found = new Map<string, Decided>()
  for (const row of rows) {
    const severity = 'severity' in row ? row.severity : ''
    const key = JSON.stringify([row.created_at, row.created_by, row.reason, row.expires_at, row.kind, severity, row.servers])
    const same = found.get(key)
    if (same) same.rows.push(row)
    else found.set(key, { key, first: row, rows: [row] })
  }
  return [...found.values()].sort((a, b) => Date.parse(a.first.expires_at) - Date.parse(b.first.expires_at))
}
