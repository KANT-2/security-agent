import type { ServerReport } from '../api/client'
import { severityRank } from './severity'

type Finding = ServerReport['findings'][number]

/** How findings are counted and put in order, as the alert does (results/finding_counts.py). */
const KINDS = ['malicious', 'available', 'ubuntu pro only', 'fixed upstream', 'none', 'no version range'] as const
export type FindingKind = (typeof KINDS)[number]
/** Given even at 0, so a reader can tell none were found. */
const ALWAYS: readonly FindingKind[] = ['malicious', 'available']

export interface FixableGroup {
  package: string
  fixedVersion: string
  count: number
  /** One of them, to lead to the package. */
  advisory: string
}

function kindOf(finding: Finding): FindingKind {
  return finding.malicious ? 'malicious' : finding.fix
}

/** How many findings of each kind, most urgent first. */
export function kindCounts(findings: Finding[]): { kind: FindingKind; count: number }[] {
  const counts = new Map<FindingKind, number>()
  for (const finding of findings) counts.set(kindOf(finding), (counts.get(kindOf(finding)) ?? 0) + 1)
  return KINDS.map((kind) => ({ kind, count: counts.get(kind) ?? 0 })).filter(
    ({ kind, count }) => count > 0 || ALWAYS.includes(kind),
  )
}

/** Fixable findings by package and fixed version, most first and then by text. */
export function fixableGroups(findings: Finding[]): FixableGroup[] {
  const groups = new Map<string, FixableGroup>()
  for (const finding of findings) {
    if (kindOf(finding) !== 'available') continue
    const name = `${finding.ecosystem}/${finding.package}`
    const fixedVersion = finding.fixed_version ?? ''
    const key = JSON.stringify([name, fixedVersion])
    const group = groups.get(key)
    if (group) group.count += 1
    else groups.set(key, { package: name, fixedVersion, count: 1, advisory: finding.advisory_id })
  }
  return [...groups.values()].sort(
    (a, b) => b.count - a.count || compare(a.package, b.package) || compare(a.fixedVersion, b.fixedVersion),
  )
}

/** In use first, then not known, then not in use, as exposure_rank. */
function exposureRank({ exposure }: Finding): number {
  if (!exposure) return 1
  return exposure.kind === 'module loaded' || exposure.kind === 'service running' ? 0 : 2
}

/** How many vulnerabilities are in what runs, not known, and in what does not. Null if it is known of none. */
export function exposureCounts(findings: Finding[]): [inUse: number, unknown: number, notInUse: number] | null {
  const counts: [number, number, number] = [0, 0, 0]
  for (const finding of findings) if (!finding.malicious) counts[exposureRank(finding)] += 1
  return counts[0] + counts[2] > 0 ? counts : null
}

/** Most urgent first, then by severity, use, package and advisory. A copy: the report is not changed. */
export function byUrgency(findings: Finding[]): Finding[] {
  // No fix and no known range share the last place.
  const rank = (finding: Finding) => Math.min(KINDS.indexOf(kindOf(finding)), KINDS.indexOf('none'))
  return [...findings].sort(
    (a, b) => rank(a) - rank(b) || severityRank(a.severity) - severityRank(b.severity) || exposureRank(a) - exposureRank(b) || compare(a.package, b.package) || compare(a.advisory_id, b.advisory_id),
  )
}

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0
}
