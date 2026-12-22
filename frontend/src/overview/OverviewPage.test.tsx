import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { Overview, PackageStanding, PlaceStanding, ServerStanding } from '../api/client'
import { OverviewPage } from './OverviewPage'

const pack = (name: string, rest: Partial<PackageStanding> = {}): PackageStanding => ({
  package: name, family: '', malicious: false, severity: 'high', fixable: true, exploited: false, running: false, vulnerabilities: 3, servers: 2, ...rest,
})
const server = (name: string, rest: Partial<ServerStanding> = {}): ServerStanding => ({
  name, judged_at: '2026-12-22T01:00:00Z', to_fix: 0, malicious: false, severity: null, unknowns: 0, unreachable: false, ...rest,
})
const NONE = { users: 0, checks: 0, classifications: 0 }

function show(overview: Overview | null, { places = [], waiting = NONE, find }: { places?: PlaceStanding[]; waiting?: typeof NONE; find?: string } = {}) {
  const fetch = vi.fn(async (path: string) => {
    if (path === '/api/overview') return overview ? new Response(JSON.stringify(overview)) : new Response('{"detail":"x"}', { status: 503 })
    if (path.startsWith('/api/overview/places')) return new Response(JSON.stringify(places))
    throw new Error(`Unexpected request ${path}`)
  })
  vi.stubGlobal('fetch', fetch)
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <OverviewPage find={find} waiting={waiting} activity={null} />
    </QueryClientProvider>,
  )
  return fetch
}

const title = () => screen.getByRole('heading', { level: 1 }).textContent
const of = (servers: ServerStanding[], packages: PackageStanding[] = []): Overview => ({ servers, packages, exploited_at: null })

afterEach(() => {
  vi.unstubAllGlobals()
  window.history.replaceState(null, '', '/')
})

it('says what to fix first, why, and on how many servers (WEB-01)', async () => {
  show(of([server('web1', { to_fix: 1, severity: 'high' })], [pack('kernel', { exploited: true, running: true, servers: 212 }), pack('redis', { family: 'PyPI', fixable: false })]))
  const row = await screen.findByRole('listitem', { name: '커널' })
  expect(title()).toBe('커널부터 고치세요')
  expect(row).toHaveTextContent('높음커널 업데이트취약점 3건, 실제 공격에 쓰임, 지금 실행 중, 재부팅 필요서버 212대')
  // A library is told apart from the distribution's package, and one without a fix is not offered as fixable.
  const library = screen.getByRole('listitem', { name: 'redis (PyPI)' })
  expect(library).toHaveTextContent('고친 버전 없음')
  expect(within(library).getByRole('button', { name: 'redis (PyPI) 자세히' })).toBeInTheDocument()
})

it('leads to the servers that have a package, or straight to the only one', async () => {
  const place = (name: string): PlaceStanding => ({ server: name, advisory_id: 'CVE-2026-1', severity: 'high', fixable: true, vulnerabilities: 1 })
  const fetch = show(of([server('a')], [pack('c++ lib', { family: 'PyPI' })]), { places: [place('web1'), place('db1')] })
  await userEvent.click(await screen.findByRole('button', { name: 'c++ lib (PyPI) 고치기' }))
  expect(await screen.findByRole('link', { name: 'web1' })).toHaveAttribute('href', '#/fix/web1/CVE-2026-1')
  expect(fetch).toHaveBeenLastCalledWith('/api/overview/places?package=c%2B%2B+lib&family=PyPI')
  expect(window.location.hash).toBe('')
})

it('opens the fix at once when only one server has it', async () => {
  show(of([server('a')], [pack('curl', { servers: 1 })]), { places: [{ server: 'web1', advisory_id: 'CVE-2026-1', severity: 'high', fixable: true, vulnerabilities: 1 }] })
  await userEvent.click(await screen.findByRole('button', { name: 'curl 고치기' }))
  await vi.waitFor(() => expect(window.location.hash).toBe('#/fix/web1/CVE-2026-1'))
})

it('never says that nothing is left while a server is not known (CHK-04)', async () => {
  show(of([server('web1'), server('mail1', { judged_at: null }), server('db1', { unknowns: 3 })]))
  expect(await screen.findByRole('heading', { name: '아직 확인하지 못한 서버가 있습니다' })).toBeInTheDocument()
  expect(screen.getByRole('link', { name: /확인 못 함 1대/ })).toHaveAttribute('href', '#/servers?state=unknown')
  expect(screen.getByRole('link', { name: /고칠 것 없음 2대/ })).toBeInTheDocument()
  expect(screen.getByText(/1대에는 확인하지 못한 항목이 있습니다/)).toBeInTheDocument()
})

it('tells a malicious package to be removed, not updated', async () => {
  show(of([server('web1')], [pack('evil', { malicious: true, severity: null, fixable: false })]))
  expect(await screen.findByRole('heading', { name: '악성 패키지 evil부터 지우세요' })).toBeInTheDocument()
  expect(screen.getByRole('listitem', { name: 'evil' })).toHaveTextContent('악성evil 지우기')
})

it('asks for a server first, and shows what waits for a decision', async () => {
  show(of([]), { waiting: { ...NONE, users: 4 } })
  expect(await screen.findByRole('heading', { name: '먼저 서버를 등록해 주세요' })).toBeInTheDocument()
  expect(screen.getByRole('link', { name: '서버 등록' })).toHaveAttribute('href', '#/servers')
  expect(screen.getByRole('link', { name: '가입 신청 4명 보기' })).toHaveAttribute('href', '#/users')
  expect(screen.queryByText(/초안/)).toBeNull()
})

it('starts with the package someone looked for', async () => {
  show(of([server('a')], ['kernel', 'curl', 'glibc'].map((name) => pack(name))), { find: 'curl' })
  expect(await screen.findByRole('listitem', { name: 'curl' })).toBeInTheDocument()
  expect(screen.queryByRole('listitem', { name: 'glibc' })).toBeNull()
})

it('says when it cannot be read', async () => {
  show(null)
  expect(await screen.findByRole('alert')).toHaveTextContent('현황을 읽지 못했습니다.')
})
