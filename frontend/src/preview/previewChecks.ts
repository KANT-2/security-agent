// The checks the preview shows: drafts, one of them the draft its conversation writes and one
// written automatically (AGT-05), and checks in use. They are tried, applied and turned off as the
// check API does it (SRV-04).
import type { CheckDetail, CheckTrial, DraftSummary, InUseSummary } from '../api/client'

const PREVIOUS = `// Telnet must not listen.
fact("port.23.open") == true`

export const SOURCE = `// Telnet must not listen, on its own port or the usual spare one.
fact("port.23.open") == true
  || fact("port.2323.open") == true`

const TELNET: CheckDetail = {
  name: 'telnet_open',
  version: 2,
  author: 'model',
  activation: 'draft',
  source: SOURCE,
  replaces: { version: 1, source: PREVIOUS, advisories: [], servers: ['db1', 'web1'] },
  advisories: [],
  unusual_characters: [],
  examples: [
    { expected: 'vulnerable', facts: { 'port.23.open': true, 'port.2323.open': false }, packages: [], octal: [] },
    { expected: 'vulnerable', facts: { 'port.23.open': false, 'port.2323.open': true }, packages: [], octal: [] },
    { expected: 'ok', facts: { 'port.23.open': false, 'port.2323.open': false }, packages: [], octal: [] },
    { expected: 'unknown', facts: {}, packages: [], octal: [] },
  ],
}

const AUTOMATIC: CheckDetail = {
  name: 'auto-CVE-2026-41001',
  version: 1,
  author: 'model',
  activation: 'draft',
  source: `// Affected only while password sign-in is on.
fact("sshd.password_authentication") == "yes"`,
  replaces: null,
  advisories: ['CVE-2026-41001'],
  unusual_characters: [],
  examples: [
    { expected: 'vulnerable', facts: { 'sshd.password_authentication': 'yes' }, packages: [], octal: [] },
    { expected: 'ok', facts: { 'sshd.password_authentication': 'no' }, packages: [], octal: [] },
  ],
}

const EARLIER: CheckDetail = {
  ...TELNET,
  version: 1,
  activation: 'active',
  source: PREVIOUS,
  replaces: null,
  examples: [
    { expected: 'vulnerable', facts: { 'port.23.open': true }, packages: [], octal: [] },
    { expected: 'ok', facts: { 'port.23.open': false }, packages: [], octal: [] },
  ],
}

const HOUSE: CheckDetail = {
  ...EARLIER,
  name: 'root_login',
  author: 'admin',
  source: `// Root must not sign in over SSH.
fact("sshd.permit_root_login") == "yes"`,
  examples: [
    { expected: 'vulnerable', facts: { 'sshd.permit_root_login': 'yes' }, packages: [], octal: [] },
    { expected: 'ok', facts: { 'sshd.permit_root_login': 'no' }, packages: [], octal: [] },
  ],
}

interface Version {
  detail: CheckDetail
  writtenBy: string | null
  hours: number
  trials: CheckTrial[]
  /** The servers it is active on. */
  on: string[]
}

const versions: Version[] = [
  { detail: AUTOMATIC, writtenBy: null, hours: 3, trials: [run(AUTOMATIC, 'web1', true), run(AUTOMATIC, 'db1', true)], on: [] },
  { detail: TELNET, writtenBy: 'kim', hours: 26, trials: [], on: [] },
  { detail: EARLIER, writtenBy: 'kim', hours: 300, trials: [run(EARLIER, 'web1', false)], on: ['db1', 'web1'] },
  { detail: HOUSE, writtenBy: 'admin', hours: 900, trials: [], on: [] },
]

/** What a check makes of a server. mail1 was never collected, so there is nothing to judge. */
function run(detail: CheckDetail, server: string, byCode: boolean): CheckTrial {
  const never = server === 'mail1'
  const unknown = never ? { subject: 'snapshot', reason: 'not collected' as const, detail: '' } : null
  const status = never ? 'unknown' : server === 'web1' ? 'vulnerable' : 'ok'
  return {
    result: { server, check: detail.name, status, detail: '', unknown, version: detail.version },
    applies: true,
    collected_at: never ? null : new Date(Date.now() - 2 * 60_000).toISOString(),
    tried_at: never ? null : new Date().toISOString(),
    by_code: byCode,
  }
}

const needed = (draft: Version) => draft.trials.every((trial) => trial.by_code)

function summary(draft: Version): DraftSummary {
  const verdicts: Record<string, number> = {}
  for (const { result } of draft.trials) verdicts[result.status] = (verdicts[result.status] ?? 0) + 1
  return {
    name: draft.detail.name,
    version: draft.detail.version,
    advisories: draft.detail.advisories,
    written_at: new Date(Date.now() - draft.hours * 3_600_000).toISOString(),
    written_by: draft.writtenBy,
    needed: needed(draft),
    verdicts,
  }
}

/** The checks in use, as the check API lists them: on each server the newest active version. */
function inUse(servers: string[]): InUseSummary[] {
  const shown = versions.filter(({ detail }) => detail.activation === 'active')
  return shown
    .map(({ detail, on }) => {
      const replaced: Record<string, number> = {}
      for (const server of on) {
        const same = shown.filter((other) => other.detail.name === detail.name && other.on.includes(server))
        const newest = Math.max(...same.map((other) => other.detail.version))
        if (newest !== detail.version) replaced[server] = newest
      }
      return {
        name: detail.name,
        version: detail.version,
        author: detail.author,
        advisories: detail.advisories,
        servers: detail.author === 'admin' ? [...servers].sort() : on.filter((server) => !(server in replaced)).sort(),
        found_on: on.slice(0, 1),
        replaced,
      }
    })
    .sort((a, b) => a.name.localeCompare(b.name) || b.version - a.version)
}

/** The answer of the check API, or undefined for another path. */
export function answerChecks(path: string, body: Record<string, unknown>, servers: string[]): object | undefined {
  if (path === '/api/checks/drafts') return versions.filter(({ detail }) => detail.activation === 'draft').map(summary)
  if (path === '/api/checks/in-use') return inUse(servers)
  const [, name, version, action] = /^\/api\/checks\/([^/]+)\/(\d+)(?:\/(\w+))?$/.exec(path) ?? []
  const check = versions.find(({ detail }) => detail.name === name && detail.version === Number(version))
  if (!check) return undefined
  const chosen = body.server ? [String(body.server)] : servers
  if (action === 'trials') return { needed: needed(check), trials: check.trials }
  if (action === 'try') {
    const trial = run(check.detail, String(body.server), false)
    if (trial.tried_at) check.trials = [...check.trials.filter((seen) => seen.result.server !== trial.result.server), trial]
    return trial
  }
  if (action === 'activate') {
    check.on = [...new Set([...check.on, ...chosen])]
    check.detail = { ...check.detail, activation: 'active' }
  }
  if (action === 'deactivate' || action === 'dismiss') {
    check.on = action === 'dismiss' ? [] : check.on.filter((server) => !chosen.includes(server))
    if (check.on.length === 0) check.detail = { ...check.detail, activation: action === 'dismiss' ? 'dismissed' : 'draft' }
  }
  return check.detail
}
