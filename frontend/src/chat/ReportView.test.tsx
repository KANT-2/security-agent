import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, it, vi } from 'vitest'
import type { ServerReport } from '../api/client'
import { ReportView } from './ReportView'

type Finding = ServerReport['findings'][number]

function finding(n: number, name: string, fix: Finding['fix'], fixedVersion: string | null = null): Finding {
  return {
    server: 'web1',
    advisory_id: `CVE-${n}`,
    ecosystem: 'Debian:13',
    package: name,
    version: '1',
    fix,
    fixed_version: fixedVersion,
    location: null,
    malicious: false,
  }
}

function many(count: number, make: (n: number) => Finding): Finding[] {
  return Array.from({ length: count }, (_, n) => make(n))
}

function show(report: Partial<ServerReport>, fixes?: boolean) {
  const full = {
    server: 'web1',
    findings: [],
    check_results: [],
    unknowns: [],
    collected_at: null,
    not_covered: [],
    nvd_checked: [],
    only_checks: false,
    suppressed: [],
    ...report,
  } as ServerReport
  return render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ReportView report={full} fixes={fixes} />
    </QueryClientProvider>,
  )
}

/** The first scheduled scan of 2026-12-22, in small. */
const FIRST_SCAN = [
  ...many(1526, (n) => finding(n, 'aaa', 'none')),
  ...many(293, (n) => finding(10_000 + n, 'linux', 'available', '6.12.122-1')),
  ...many(5, (n) => finding(20_000 + n, 'sudo', 'available', '1.9.16p2-3+deb13u1')),
]

/** The buttons that open a folded list, besides those that say why something is vulnerable. */
const folds = () => screen.queryAllByRole('button').filter((each) => each.textContent !== '왜 취약한가')

it('sums up a long result with counts and packages, and folds the list', async () => {
  show({ findings: FIRST_SCAN })
  expect(screen.getByText('악성 0 · 고칠 수 있음 298 · 고친 버전 없음 1,526')).toBeInTheDocument()
  expect(screen.getAllByRole('listitem').map((item) => item.textContent)).toEqual([
    'Debian:13/linux 293건 · 6.12.122-1에서 고쳐짐',
    'Debian:13/sudo 5건 · 1.9.16p2-3+deb13u1에서 고쳐짐',
  ])

  const fold = screen.getByRole('button', { name: '새 취약점 1,824건' })
  expect(fold).toHaveAttribute('aria-expanded', 'false')
  await userEvent.click(fold)
  expect(fold).toHaveAttribute('aria-expanded', 'true')
  const items = screen.getAllByRole('listitem')
  expect(items).toHaveLength(2 + 1824)
  // What can be fixed comes first.
  expect(items[2]).toHaveTextContent('Debian:13/linux 1 CVE-10000 · 6.12.122-1에서 고쳐짐')

  await userEvent.click(fold)
  expect(screen.getAllByRole('listitem')).toHaveLength(2)
}, 30_000)

it('shows a short list as it is, without summing it up again', () => {
  show({ findings: [finding(1, 'openssl', 'available', '3.0.2'), finding(2, 'bash', 'available')] })
  expect(folds()).toEqual([])
  expect(screen.queryByText('고칠 수 있는 것 (패키지와 고친 버전별)')).not.toBeInTheDocument()
  expect(screen.getAllByRole('listitem').map((item) => item.textContent)).toEqual([
    'Debian:13/bash 1 CVE-2 · 고쳐졌지만 고친 버전이 적혀 있지 않음 왜 취약한가',
    'Debian:13/openssl 1 CVE-1 · 3.0.2에서 고쳐짐 왜 취약한가',
  ])
})

it('never folds malicious packages and checks', () => {
  const malicious = many(8, (n) => ({ ...finding(n, `evil${n}`, 'none'), malicious: true }))
  const checks = many(8, (n) => finding(n, 'x', 'none')).map((_, n) => ({
    server: 'web1',
    check: `check${n}`,
    version: 1,
    status: 'vulnerable',
    detail: '',
    unknown: null,
  }))
  show({ findings: malicious, check_results: checks as ServerReport['check_results'] })
  expect(screen.getByText('악성 8 · 고칠 수 있음 0 · 점검 8')).toBeInTheDocument()
  expect(folds()).toEqual([])
  expect(screen.getAllByRole('listitem')).toHaveLength(16)
})

it('lists what an administrator suppressed apart, and keeps the verdict (AGT-04)', () => {
  const until = '2027-01-10T09:00:00Z'
  const reason = 'Only <b>reachable</b> from the office'
  show({
    findings: [finding(1, 'openssh', 'available', '2'), finding(2, 'zlib', 'none')],
    check_results: [
      { server: 'web1', check: 'ports', version: 3, status: 'vulnerable', detail: 'telnet is open', unknown: null },
      { server: 'web1', check: 'root', version: 1, status: 'ok', detail: '', unknown: null },
    ],
    suppressed: [
      { kind: 'advisory', target: 'CVE-1', until, reason, suppressed_by: 'jina' },
      { kind: 'check', target: 'ports', until, reason: 'Firewall', suppressed_by: 'kim' },
      { kind: 'check', target: 'root', until, reason: 'Not needed', suppressed_by: 'kim' },
    ],
  })
  expect(screen.getByText('악성 0 · 고칠 수 있음 0 · 고친 버전 없음 1 · 점검 1 · 무시됨 2')).toBeInTheDocument()
  expect(screen.getByRole('heading')).toHaveTextContent('web1 취약')
  const items = screen.getAllByRole('listitem').map((item) => item.textContent)
  expect(items.slice(0, 2)).toEqual(['Debian:13/zlib 1 CVE-2 · 아직 고친 버전 없음 왜 취약한가', 'root@1 양호'])
  expect(items).toHaveLength(4)
  expect(items[2]).toContain('CVE-1 취약점 · Debian:13/openssh 12027년 1월 10일')
  expect(items[2]).toContain(`무시한 사람 jina사유: ${reason}`)
  expect(items[3]).toContain('ports 점검 · ports@3 (telnet is open)')
  expect(screen.getByText(/고쳐진 것은 아니며/)).toBeInTheDocument()
})

it('is still vulnerable when all that was found is suppressed (AGT-04)', () => {
  const until = '2027-01-10T09:00:00Z'
  show({
    findings: [finding(1, 'openssh', 'available', '2')],
    suppressed: [{ kind: 'advisory', target: 'CVE-1', until, reason: 'Accepted', suppressed_by: 'jina' }],
  })
  expect(screen.getByRole('heading')).toHaveTextContent('web1 취약')
  expect(screen.getByText('무시됨 1')).toBeInTheDocument()
})

it('does not say zero were found where nothing could be read', () => {
  // CHK-04: an unreachable server has no findings, which does not make it free of them.
  show({ unknowns: [{ subject: 'web1', reason: 'connection failed', detail: '' }] as ServerReport['unknowns'] })
  expect(screen.getByText('확인 불가 1')).toBeInTheDocument()
  expect(screen.queryByText(/악성 0/)).not.toBeInTheDocument()
})

it('folds what is left after the ten packages with the most to fix', async () => {
  const findings = Array.from({ length: 12 }, (_, p) =>
    many(12 - p, (n) => finding(p * 100 + n, `p${String(p).padStart(2, '0')}`, 'available', '2')),
  ).flat()
  show({ findings })
  const shown = screen.getAllByRole('listitem')
  expect(shown).toHaveLength(10)
  expect(shown[0]).toHaveTextContent('Debian:13/p00 12건 · 2에서 고쳐짐')
  await userEvent.click(screen.getByRole('button', { name: '고칠 수 있는 패키지 2개 더' }))
  const lists = screen.getAllByRole('list')
  expect(within(lists[1]).getAllByRole('listitem')).toHaveLength(2)
})

it('leads from a vulnerability to its runbook only where results are stored (#209)', () => {
  const findings = [finding(1, 'openssl', 'available', '3.0.2'), { ...finding(2, 'evil', 'none'), malicious: true }]
  const { unmount } = show({ findings })
  expect(screen.queryByRole('link')).toBeNull()
  unmount()
  show({ findings }, true)
  expect(screen.getAllByRole('link').map((link) => link.getAttribute('href'))).toEqual(['#/fix/web1/CVE-2', '#/fix/web1/CVE-1'])
})

it('puts the more severe first and says what an administrator lowered (#39)', () => {
  show({
    findings: [
      { ...finding(1, 'aaa', 'none'), severity: 'low', lowered_from: 'high' },
      { ...finding(2, 'bbb', 'none'), severity: 'critical' },
      finding(3, 'ccc', 'none'),
    ],
  })
  expect(screen.getAllByRole('listitem').map((item) => item.textContent)).toEqual([
    'Debian:13/bbb 1 CVE-2 · 매우 높음 · 아직 고친 버전 없음 왜 취약한가',
    'Debian:13/ccc 1 CVE-3 · 아직 고친 버전 없음 왜 취약한가',
    'Debian:13/aaa 1 CVE-1 · 낮음 (관리자가 높음에서 낮춤) · 아직 고친 버전 없음 왜 취약한가',
  ])
})

it('says why something is vulnerable only once asked (AGT-02)', async () => {
  const fetch = vi.fn(async () => new Response(JSON.stringify([{ id: 'CVE-1', title: '', details: 'A race in sshd', source: 'OSV', markdown: false, covers: [], left_out: 0 }])))
  vi.stubGlobal('fetch', fetch)
  show({ findings: [finding(1, 'openssh', 'none')] })
  expect(fetch).not.toHaveBeenCalled()
  await userEvent.click(screen.getByRole('button', { name: 'CVE-1가 왜 취약한지 보기' }))
  expect(await screen.findByText('A race in sshd')).toBeInTheDocument()
  expect(fetch).toHaveBeenCalledWith('/api/vulnerabilities?id=CVE-1')
  vi.unstubAllGlobals()
})
