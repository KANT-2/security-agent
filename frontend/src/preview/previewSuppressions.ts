// The results the preview shows as open and as hidden from the alerts. Hiding one and showing it
// again work as the suppression API does it (AGT-04).
import type { OpenResultSummary, SuppressionSummary } from '../api/client'

const DAY = 24 * 60 * 60 * 1000
const later = (days: number) => new Date(Date.now() + days * DAY).toISOString()

let made: SuppressionSummary[] = [
  {
    id: 1,
    kind: 'advisory',
    target: 'CVE-2024-6387',
    servers: ['db1'],
    reason: '외부에서 접속할 수 없는 서버이고, 다음 점검일에 업데이트합니다.',
    created_by: 'admin',
    created_at: later(-3),
    expires_at: later(27),
  },
]

const found: OpenResultSummary[] = [
  { kind: 'advisory', target: 'MAL-2026-1187', malicious: true, packages: ['colorsys-utils'], servers: ['web1'] },
  { kind: 'advisory', target: 'CVE-2024-6387', malicious: false, packages: ['openssh-server'], servers: ['db1', 'web1'] },
  { kind: 'advisory', target: 'CVE-2026-41001', malicious: false, packages: ['libssl3', 'openssl'], servers: ['db1', 'web1'] },
  { kind: 'check', target: 'root_login', malicious: false, packages: [], servers: ['db1'] },
]

const hiddenOn = (result: OpenResultSummary) =>
  made.filter((each) => each.kind === result.kind && each.target === result.target).flatMap((each) => each.servers)

/** The answer of the suppression API, null for one without a body, or undefined for another path. */
export function answerSuppressions(path: string, method: string, body: Record<string, unknown>): object | null | undefined {
  if (path === '/api/suppressions/open-results') {
    return found
      .map((each) => ({ ...each, servers: each.servers.filter((server) => !hiddenOn(each).includes(server)) }))
      .filter((each) => each.servers.length > 0)
  }
  if (path === '/api/suppressions' && method === 'POST') {
    const { kind, target, servers, reason, days } = body as Pick<SuppressionSummary, 'kind' | 'target' | 'servers' | 'reason'> & { days: number }
    const id = Math.max(0, ...made.map((each) => each.id)) + 1
    const added = { id, kind, target, servers, reason, created_by: 'admin', created_at: later(0), expires_at: later(days) }
    made = [added, ...made]
    return added
  }
  if (path === '/api/suppressions') return made
  const revoked = /^\/api\/suppressions\/(\d+)\/revoke$/.exec(path)
  if (!revoked) return undefined
  made = made.filter((each) => each.id !== Number(revoked[1]))
  return null
}
