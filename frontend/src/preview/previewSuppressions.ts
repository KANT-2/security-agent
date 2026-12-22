// The results the preview shows as open and as hidden from the alerts. Hiding one and showing it
// again work as the suppression API does it (AGT-04).
import type { LoweringSummary, OpenResultSummary, SuppressionSummary } from '../api/client'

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
  // One decision on a package holds several vulnerabilities.
  ...['curl', 'vim', 'perl', 'cups', 'libtiff', 'nginx', 'redis', 'git', 'glib', 'dbus', 'gawk', 'tar'].flatMap((_, n) =>
    Array.from({ length: (n % 4) + 1 }, (_, k): SuppressionSummary => ({
      ...{ id: 10 + n * 10 + k, kind: 'advisory', target: `CVE-2025-${10_000 + n * 10 + k}`, created_by: 'admin' },
      servers: n % 3 ? [`app-${String(n).padStart(3, '0')}`] : ['web1', 'db1', 'web-001', 'web-002', 'web-003'],
      reason: ['다음 점검일에 업데이트', '쓰지 않는 기능', '밖에서 접속할 수 없음'][n % 3],
      ...{ created_at: later(-n - 1), expires_at: later(n * 2 + 1) },
    })),
  ),
]

let lowered: LoweringSummary[] = [
  {
    id: 100,
    kind: 'advisory',
    target: 'CVE-2023-4911',
    servers: ['web1'],
    reason: '로컬 사용자가 없는 서버입니다.',
    created_by: 'admin',
    created_at: later(-1),
    expires_at: later(29),
    severity: 'medium',
    lowered_from: 'high',
  },
]

const found: OpenResultSummary[] = [
  { kind: 'advisory', target: 'MAL-2026-1187', malicious: true, packages: ['colorsys-utils'], servers: ['web1'], severity: null, lowerable: [] },
  { kind: 'advisory', target: 'CVE-2024-6387', malicious: false, packages: ['openssh-server'], servers: ['db1', 'web1'], severity: 'high', lowerable: ['db1', 'web1'] },
  { kind: 'advisory', target: 'CVE-2026-41001', malicious: false, packages: ['libssl3', 'openssl'], servers: ['db1', 'web1'], severity: null, lowerable: [] },
  { kind: 'check', target: 'root_login', malicious: false, packages: [], servers: ['db1'], severity: null, lowerable: [] },
]

const hiddenOn = (result: OpenResultSummary) =>
  made.filter((each) => each.kind === result.kind && each.target === result.target).flatMap((each) => each.servers)

/** The answer of the suppression API, null for one without a body, or undefined for another path. */
export function answerSuppressions(path: string, method: string, body: Record<string, unknown>): object | null | undefined {
  if (path === '/api/suppressions/open-results') {
    return found
      .map((each) => {
        const done = lowered.filter((one) => one.target === each.target).flatMap((one) => one.servers)
        return {
          ...each,
          servers: each.servers.filter((server) => !hiddenOn(each).includes(server)),
          lowerable: each.lowerable.filter((server) => !hiddenOn(each).includes(server) && !done.includes(server)),
        }
      })
      .filter((each) => each.servers.length > 0)
  }
  if (path === '/api/suppressions/lowered' && method === 'POST') {
    const { target, servers, reason, days, severity, lowered_from } = body as unknown as LoweringSummary & { days: number }
    const id = Math.max(99, ...lowered.map((each) => each.id)) + 1
    const added: LoweringSummary = {
      ...{ id, kind: 'advisory', target, servers, reason, severity, lowered_from },
      ...{ created_by: 'admin', created_at: later(0), expires_at: later(days) },
    }
    lowered = [added, ...lowered]
    return added
  }
  if (path === '/api/suppressions/lowered') return lowered
  if (path === '/api/suppressions' && method === 'POST') {
    const { kind, target, servers, reason, days } = body as Pick<SuppressionSummary, 'kind' | 'target' | 'servers' | 'reason'> & { days: number }
    const id = Math.max(0, ...made.map((each) => each.id)) + 1
    const added = { id, kind, target, servers, reason, created_by: 'admin', created_at: later(0), expires_at: later(days) }
    made = [added, ...made]
    return added
  }
  if (path === '/api/suppressions') return made
  if (path === '/api/suppressions/revoke') {
    made = made.filter((each) => !(body.ids as number[]).includes(each.id))
    return null
  }
  const revoked = /^\/api\/suppressions\/(\d+)\/revoke$/.exec(path)
  if (!revoked) return undefined
  made = made.filter((each) => each.id !== Number(revoked[1]))
  lowered = lowered.filter((each) => each.id !== Number(revoked[1]))
  return null
}
