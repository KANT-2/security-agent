import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { ServerScanView, ServerSummary } from '../api/client'
import { ServersPage } from './ServersPage'

const WEB1: ServerSummary = { name: 'web1', user: 'scan', address: '192.0.2.10', port: 22 }
const AT = '2026-12-22T03:00:00Z'
const RUNNING: ServerScanView = { state: 'running', stage: 'collecting', started_by: 'kim', started_at: AT, root_files: [] }
const FINISHED: ServerScanView = {
  state: 'finished',
  started_by: 'kim',
  started_at: AT,
  ended_at: AT,
  verdict: 'vulnerable',
  root_files: [],
  report: {
    server: 'web1',
    findings: [],
    check_results: [{ server: 'web1', check: 'telnet_open', status: 'vulnerable', detail: '', unknown: null, version: 1 }],
    unknowns: [],
    collected_at: AT,
    not_covered: [],
    nvd_checked: [],
    only_checks: false,
    suppressed: [],
  },
}

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status })
}

/** A page with web1, whose scan reads as `scans` one after another; the last one stays. */
function show(scans: (ServerScanView | null)[], post: () => Response = () => json(RUNNING, 202)) {
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    if (path === '/api/servers') return json([WEB1])
    if (path === '/api/servers/web1/scan') {
      if (init?.method === 'POST') return post()
      return json(scans.length > 1 ? scans.shift() : scans[0])
    }
    if (path.startsWith('/api/servers/web1/root/')) return json({})
    throw new Error(`Unexpected request ${init?.method ?? 'GET'} ${path}`)
  })
  vi.stubGlobal('fetch', fetch)
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ServersPage />
    </QueryClientProvider>,
  )
  return fetch
}

const starts = (fetch: ReturnType<typeof show>) =>
  fetch.mock.calls.filter(([path, init]) => path === '/api/servers/web1/scan' && init?.method === 'POST')

afterEach(() => vi.unstubAllGlobals())

it('starts a scan, follows it and shows what code found (#209)', async () => {
  const fetch = show([null, FINISHED])
  const user = userEvent.setup()
  const row = await screen.findByRole('listitem', { name: 'web1' })
  await user.click(within(row).getByRole('button', { name: '지금 점검' }))
  expect(await within(row).findByRole('status')).toHaveTextContent('서버에서 항목을 수집하고 있습니다.')
  expect(within(row).getByRole('button', { name: '점검하는 중' })).toBeDisabled()
  expect(starts(fetch)).toHaveLength(1)

  expect(await within(row).findByText(/점검 끝남/, {}, { timeout: 4000 })).toHaveTextContent('kim')
  const found = within(row).getByText('찾은 것').closest('details')
  expect(found).toHaveAttribute('open')
  expect(found).toHaveTextContent('telnet_open')
  expect(within(row).getByRole('button', { name: '지금 점검' })).toBeEnabled()
})

it('keeps an earlier result folded', async () => {
  show([FINISHED])
  expect((await screen.findByText('찾은 것')).closest('details')).not.toHaveAttribute('open')
})

it('says why a scan could not start', async () => {
  show([null], () => json({ detail: 'web1 is being scanned now', code: 'scan_running' }, 400))
  await userEvent.click(await screen.findByRole('button', { name: '지금 점검' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('점검을 시작하지 못했습니다. 이 서버를 이미 점검하고 있습니다.')
})

it('never shows a failed scan or one without an end as finished (CHK-04)', async () => {
  show([{ state: 'failed', failure: 'DatabaseError', started_at: AT, root_files: [] }])
  expect(await screen.findByRole('alert')).toHaveTextContent('오류 종류: DatabaseError')
  expect(screen.queryByText(/점검 끝남/)).toBeNull()
})

it('says that a scan has no recorded end', async () => {
  show([{ state: 'lost', started_at: AT, root_files: [] }])
  expect(await screen.findByRole('status')).toHaveTextContent('점검이 끝난 기록이 없습니다')
})

it('says that the details are gone once the web server was started again', async () => {
  show([{ ...FINISHED, report: null }])
  expect(await screen.findByText(/웹 서버를 다시 시작하기 전까지만/)).toBeInTheDocument()
  expect(screen.queryByText('찾은 것')).toBeNull()
})

it('saves decisions on files that need root, then scans again (SRV-05)', async () => {
  const fetch = show([{ ...FINISHED, root_files: [{ fact: 'sudoers', path: '/etc/sudoers' }] }])
  const user = userEvent.setup()
  await userEvent.click(await screen.findByText('허락이 필요한 파일 1개'))
  const card = await screen.findByRole('article', { name: 'web1의 root 읽기 요청' })
  expect(screen.queryByRole('button', { name: '다시 점검' })).toBeNull()
  await user.click(within(card).getByRole('button', { name: '이번만' }))
  const again = await screen.findByRole('button', { name: '다시 점검' })
  const [, saved] = fetch.mock.calls.find(([path]) => path === '/api/servers/web1/root/sudoers')!
  expect(JSON.parse(saved!.body as string)).toEqual({ decision: 'once' })
  await user.click(again)
  expect(await screen.findByText('서버에서 항목을 수집하고 있습니다.')).toBeInTheDocument()
  expect(starts(fetch)).toHaveLength(1)
})

it('does not offer to scan again after a file was denied', async () => {
  show([{ ...FINISHED, root_files: [{ fact: 'sudoers', path: '/etc/sudoers' }] }])
  await userEvent.click(await screen.findByText('허락이 필요한 파일 1개'))
  const card = await screen.findByRole('article', { name: 'web1의 root 읽기 요청' })
  await userEvent.click(within(card).getByRole('button', { name: '거부' }))
  expect(await within(card).findByText(/거부했습니다/)).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: '다시 점검' })).toBeNull()
})
