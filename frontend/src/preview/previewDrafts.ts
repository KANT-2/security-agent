// The drafts the preview shows: the one its conversation writes and one written automatically
// (AGT-05). They are tried and decided on as the check API does it (SRV-04).
import type { CheckDetail, CheckTrial, DraftSummary } from '../api/client'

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

interface Draft {
  detail: CheckDetail
  writtenBy: string | null
  hours: number
  trials: CheckTrial[]
}

const drafts: Draft[] = [
  { detail: AUTOMATIC, writtenBy: null, hours: 3, trials: [run(AUTOMATIC, 'web1', true), run(AUTOMATIC, 'db1', true)] },
  { detail: TELNET, writtenBy: 'kim', hours: 26, trials: [] },
]

/** What a draft makes of a server. mail1 was never collected, so there is nothing to judge. */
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

const needed = (draft: Draft) => draft.trials.every((trial) => trial.by_code)

function summary(draft: Draft): DraftSummary {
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

/** The answer of the check API for a draft, or undefined for another path. */
export function answerDrafts(path: string, body: Record<string, unknown>): object | undefined {
  if (path === '/api/checks/drafts') return drafts.filter(({ detail }) => detail.activation === 'draft').map(summary)
  const [, name, version, action] = /^\/api\/checks\/([^/]+)\/(\d+)(?:\/(\w+))?$/.exec(path) ?? []
  const draft = drafts.find(({ detail }) => detail.name === name && detail.version === Number(version))
  if (!draft) return undefined
  if (action === 'trials') return { needed: needed(draft), trials: draft.trials }
  if (action === 'try') {
    const trial = run(draft.detail, String(body.server), false)
    if (trial.tried_at) draft.trials = [...draft.trials.filter((seen) => seen.result.server !== trial.result.server), trial]
    return trial
  }
  if (action === 'activate') draft.detail = { ...draft.detail, activation: 'active' }
  if (action === 'dismiss') draft.detail = { ...draft.detail, activation: 'dismissed' }
  return draft.detail
}
