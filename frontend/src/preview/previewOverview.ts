// Where many made-up servers stand and what to fix on them, for the preview. `web1`, `db1` and
// `mail1` are the servers whose pages hold more.
import type { Overview, PackageFix, PackageStanding, PlaceStanding, ServerFixes, ServerStanding } from '../api/client'

const HOUR = 60 * 60 * 1000
const judged = new Date(Date.now() - 2 * HOUR).toISOString()

/** The registered names: a fleet, so that lists are as long as they get. */
export const FLEET = [
  'web1',
  'db1',
  'mail1',
  ...(['web', 'app', 'db', 'edge'] as const).flatMap((role) =>
    Array.from({ length: 24 }, (_, n) => `${role}-${String(n + 1).padStart(3, '0')}`),
  ),
]

function standing(name: string, n: number): ServerStanding {
  const base = { name, malicious: false, unreachable: false, unknowns: n % 4, judged_at: judged }
  if (name === 'mail1') return { ...base, judged_at: null, to_fix: 0, severity: null, unknowns: 0 }
  if (n % 17 === 9) return { ...base, unreachable: true, to_fix: 2, severity: 'medium' }
  if (n % 5 === 4) return { ...base, to_fix: 0, severity: null }
  return n % 3 === 2 ? { ...base, to_fix: 3, severity: 'medium' } : { ...base, to_fix: 6 + (n % 5), severity: 'high' }
}

const pack = (name: string, severity: PackageStanding['severity'], servers: number, rest: Partial<PackageStanding> = {}): PackageStanding => ({
  package: name,
  family: '',
  malicious: false,
  severity,
  fixable: true,
  exploited: false,
  running: false,
  vulnerabilities: 3,
  servers,
  ...rest,
})

const PACKAGES = [
  pack('kernel', 'high', 71, { exploited: true, running: true, vulnerabilities: 212 }),
  pack('log4j-core', 'critical', 1, { family: 'Maven', vulnerabilities: 4 }),
  pack('openssh', 'high', 48, { running: true }),
  pack('glibc', 'high', 33),
  pack('postgresql-15', 'high', 12, { running: true, vulnerabilities: 5 }),
  pack('curl', 'medium', 41),
  pack('openssl', 'medium', 40, { vulnerabilities: 2 }),
  pack('jinja2', 'medium', 22, { family: 'PyPI', vulnerabilities: 1 }),
  pack('perl', 'low', 71, { vulnerabilities: 1 }),
  pack('libtiff', 'low', 9, { vulnerabilities: 6, fixable: false }),
]

export const OVERVIEW: Overview = { servers: FLEET.map(standing), packages: PACKAGES, exploited_at: judged }

const fix = (name: string, severity: PackageFix['severity'], from: string, to: string | null, rest: Partial<PackageFix> = {}): PackageFix => ({
  ecosystem: 'Debian:12',
  package: name,
  version: from,
  location: null,
  kernel: false,
  malicious: false,
  severity,
  exposure: null,
  fixable: to ? 1 : 0,
  fixed_version: to,
  restart: 'unknown',
  runbook: 'CVE-2024-13176',
  advisories: ['CVE-2024-13176', 'CVE-2024-9143'],
  records: ['DEBIAN-CVE-2024-13176', 'DEBIAN-CVE-2024-9143'],
  ...rest,
})

let left = [
  fix('linux', 'high', '6.1.90-1', '6.1.119-1', { kernel: true, restart: 'reboot', advisories: ['CVE-2024-1086', 'CVE-2024-26925', 'CVE-2024-35849'], records: ['DEBIAN-CVE-2024-1086'], runbook: 'CVE-2024-1086' }),
  fix('openssh', 'high', '1:9.2p1-2+deb12u2', '1:9.2p1-2+deb12u3', { exposure: { kind: 'service running', names: ['ssh.service'] }, advisories: ['CVE-2024-6387'], records: ['DEBIAN-CVE-2024-6387'], runbook: 'CVE-2024-6387' }),
  fix('openssl', 'medium', '3.0.14-1~deb12u2', '3.0.15-1~deb12u1'),
  ...['curl', 'glibc', 'krb5', 'nghttp2', 'gnutls28', 'libxml2', 'expat', 'zlib', 'ncurses'].map((name, n) =>
    fix(name, n % 2 ? 'low' : 'medium', '1.2.3-1', n === 7 ? null : '1.2.3-1+deb12u1', { advisories: [`CVE-2024-${20000 + n}`], records: [`DEBIAN-CVE-2024-${20000 + n}`], runbook: `CVE-2024-${20000 + n}` }),
  ),
]

/** The answers about all servers and what to fix on one, or undefined for another path. */
export function answerOverview(path: string, method: string, body: Record<string, unknown>): object | undefined {
  if (path === '/api/overview') return OVERVIEW
  if (path.startsWith('/api/overview/places')) {
    const count = PACKAGES.find((each) => path.includes(`package=${each.package}&`))?.servers ?? 1
    return FLEET.filter((name) => name !== 'mail1')
      .slice(0, count)
      .map((server, n): PlaceStanding => ({ server, advisory_id: 'CVE-2024-13176', severity: n < 20 ? 'high' : 'medium', fixable: true, vulnerabilities: 3 }))
  }
  if (/^\/api\/servers\/[^/]+\/fixes$/.test(path)) {
    return (path.includes('/mail1/') ? { packages: [], unsettled: 'not collected' } : { packages: left, unsettled: 'incomplete' }) satisfies ServerFixes
  }
  if (path === '/api/suppressions/together' && method === 'POST') {
    const targets = body.targets as string[]
    left = left.filter((each) => !each.records.some((record) => targets.includes(record)))
    return { count: targets.length, expires_at: new Date(Date.now() + Number(body.days) * 24 * HOUR).toISOString() }
  }
  return undefined
}
