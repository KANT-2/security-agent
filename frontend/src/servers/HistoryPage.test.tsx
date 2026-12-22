import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { HistoryChange, HistoryScan, ServerHistory, StoredResults } from '../api/client'
import { HistoryPage } from './HistoryPage'

const NEVER: StoredResults = { judged_at: null, report: null }

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status })
}

const at = (hour: number) => new Date(Date.UTC(2026, 11, 22, hour)).toISOString()

const scan = (hour: number, rest: Partial<HistoryScan> = {}): HistoryScan => ({
  at: at(hour),
  manual: false,
  started_by: null,
  action: 'kept',
  reason: null,
  ended: true,
  verdict: null,
  failure: '',
  changes: [],
  more: 0,
  ...rest,
})

const change = (kind: HistoryChange['kind'], name: string, rest: Partial<HistoryChange> = {}): HistoryChange => ({
  kind,
  name,
  gone: false,
  package: '',
  location: '',
  status: null,
  reason: null,
  ...rest,
})

function show(parts: Partial<ServerHistory>[], results: StoredResults = NEVER) {
  const fetch = vi.fn(async (path: string) => {
    if (path === '/api/servers/web1/results') return json(results)
    if (path.startsWith('/api/servers/web1/history')) return json({ scans: [], suppressions: [], before: null, ...parts.shift() })
    throw new Error(`Unexpected request ${path}`)
  })
  vi.stubGlobal('fetch', fetch)
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <HistoryPage server="web1" />
    </QueryClientProvider>,
  )
  return fetch
}

afterEach(() => vi.unstubAllGlobals())

it('tells what a scan did, why, and what it changed (#209)', async () => {
  show([
    {
      scans: [
        scan(9, { manual: true, started_by: 'kim', action: null, verdict: 'ok', changes: [change('vulnerability', 'CVE-1', { gone: true, package: 'Debian:12/bash 5.2' })] }),
        scan(6, {
          action: 'collected',
          reason: 'shell login',
          changes: [
            change('malicious', 'MAL-1', { package: 'PyPI/evil 1.0' }),
            change('check', 'telnet_open@1', { status: 'vulnerable' }),
            change('unknown', 'dpkg', { reason: 'timed out' }),
          ],
        }),
      ],
    },
  ])
  const [manual, scheduled] = (await screen.findAllByText(/관리자 점검|^정기 점검$/)).map((e) => e.closest('li')!)
  expect(manual).toHaveTextContent('kim')
  // What is gone has no runbook left to lead to.
  expect(within(manual).queryByRole('link')).toBeNull()
  expect(within(scheduled).getByRole('link', { name: 'MAL-1' })).toHaveAttribute('href', '#/fix/web1/MAL-1')
  expect(manual).toHaveTextContent(/없어진 것.*Debian:12\/bash 5\.2 CVE-1/)
  expect(scheduled).toHaveTextContent('서버를 새로 수집 (셸 접속이 있었음)')
  expect(scheduled).toHaveTextContent('악성 패키지 PyPI/evil 1.0 MAL-1')
  expect(scheduled).toHaveTextContent('telnet_open@1 취약')
  expect(scheduled).toHaveTextContent('확인 불가: dpkg (시간 초과)')
})

it('folds scans that changed nothing, but never one that failed (CHK-04)', async () => {
  show([{ scans: [scan(12), scan(9), scan(6, { failure: 'OSError' }), scan(3)] }])
  const quiet = await screen.findByRole('button', { name: /바뀐 것 없는 정기 점검 2번/ })
  expect(screen.getByText('끝내지 못했습니다. 알 수 없는 오류가 났습니다 (OSError).')).toBeInTheDocument()
  expect(screen.getAllByText('정기 점검')).toHaveLength(2)
  await userEvent.click(quiet)
  expect(screen.getAllByText('정기 점검')).toHaveLength(4)
})

it('does not show a scan without an end as finished', async () => {
  show([{ scans: [scan(9, { manual: true, action: null, ended: false })] }])
  expect(await screen.findByText(/끝난 기록이 없습니다/)).toBeInTheDocument()
})

it('puts suppressions among the scans, with who and why', async () => {
  const event = { target_kind: 'check' as const, target: 'telnet_open', reason: '옮기는 중', until: at(23) }
  show([
    {
      scans: [scan(9), scan(3)],
      suppressions: [
        { ...event, at: at(8), event: 'expired', login: null },
        { ...event, at: at(5), event: 'made', login: 'kim' },
      ],
    },
  ])
  const items = within((await screen.findByText('결과 무시 시작')).closest('ol')!).getAllByRole('listitem')
  expect(items).toHaveLength(4)
  expect(items[1]).toHaveTextContent('결과 무시 기간 끝남')
  expect(items[2]).toHaveTextContent(/telnet_open.*kim.*사유: 옮기는 중/)
})

it('reads older scans when asked, from where the last part ended', async () => {
  const fetch = show([
    { scans: [scan(9, { manual: true, started_by: 'kim' })], before: at(9) },
    { scans: [scan(6, { manual: true, started_by: 'lee' })] },
  ])
  await userEvent.click(await screen.findByRole('button', { name: '이전 점검 더 보기' }))
  expect(await screen.findByText('lee')).toBeInTheDocument()
  expect(screen.getByText('kim')).toBeInTheDocument()
  expect(fetch.mock.calls.map(([path]) => path)).toContain(`/api/servers/web1/history?before=${encodeURIComponent(at(9))}`)
  expect(screen.queryByRole('button', { name: '이전 점검 더 보기' })).toBeNull()
})

it('never takes a server nobody judged for a safe one (CHK-04)', async () => {
  show([{}])
  expect(await screen.findByText(/안전하다는 뜻이 아닙니다/)).toBeInTheDocument()
  expect(screen.getByText('지난 점검이 없습니다.')).toBeInTheDocument()
})

it('shows what is stored now as the scan page does', async () => {
  show([{}], {
    judged_at: at(9),
    report: {
      server: 'web1',
      findings: [],
      check_results: [{ server: 'web1', check: 'telnet_open', status: 'vulnerable', detail: '', unknown: null, version: 1 }],
      unknowns: [],
      collected_at: at(9),
      not_covered: [],
      nvd_checked: [],
      only_checks: false,
      suppressed: [],
    },
  })
  expect(await screen.findByText(/마지막으로 판정했습니다/)).toBeInTheDocument()
  expect(screen.getByText('telnet_open@1')).toBeInTheDocument()
})
