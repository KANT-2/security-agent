import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { LoweringSummary, OpenResultSummary, SuppressionSummary } from '../api/client'
import { ChatApp } from '../chat/ChatApp'
import { RESULT_PAGE } from './OpenResultList'
import { SuppressionsPage } from './SuppressionsPage'
import { formatDate } from './suppressionLists'
import { askConfirm } from '../common/askConfirm'

vi.mock('../common/askConfirm', () => ({ askConfirm: vi.fn(async () => true) }))

const HIDDEN: SuppressionSummary = {
  id: 7,
  kind: 'advisory',
  target: 'CVE-2026-1',
  servers: ['db1'],
  reason: '<b>No</b> fix yet',
  created_by: 'kim',
  created_at: '2026-12-20T05:00:00Z',
  expires_at: '2027-01-19T05:00:00Z',
}
const OPEN: OpenResultSummary = { kind: 'advisory', target: 'CVE-2026-2', malicious: false, packages: ['openssl'], servers: ['db1', 'web1'], severity: 'high', lowerable: ['db1', 'web1'] }
const EVIL: OpenResultSummary = { ...OPEN, target: 'MAL-2026-1', malicious: true, packages: ['evil'], servers: ['web1'], severity: null, lowerable: [] }
const CHECK: OpenResultSummary = { ...OPEN, kind: 'check', target: 'telnet', packages: [], servers: ['db1'], severity: null, lowerable: [] }

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status })
}

/** A fake server that hides and shows results as the API does, or answers a change with `refuse`. */
function serve({ hidden = [HIDDEN], open = [EVIL, OPEN, CHECK], refuse }: { hidden?: SuppressionSummary[]; open?: OpenResultSummary[]; refuse?: Response } = {}) {
  let made = hidden
  let left = open
  let lowered: LoweringSummary[] = []
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET'
    if (path === '/api/suppressions/open-results') return json(left)
    if (path === '/api/suppressions' && method === 'GET') return json(made)
    if (path === '/api/suppressions/lowered' && method === 'GET') return json(lowered)
    if (path === '/api/suppressions/lowered') {
      if (refuse) return refuse
      const { target, servers, reason, severity, lowered_from } = JSON.parse(String(init?.body))
      const added = { ...HIDDEN, id: 9, target, servers, reason, severity, lowered_from }
      lowered = [added]
      return json(added, 201)
    }
    if (path === '/api/suppressions/9/revoke') {
      lowered = []
      return new Response(null, { status: 204 })
    }
    if (path === '/api/suppressions') {
      if (refuse) return refuse
      const { kind, target, servers, reason } = JSON.parse(String(init?.body))
      const added = { ...HIDDEN, id: 8, kind, target, servers, reason }
      made = [added, ...made]
      left = left
        .map((each) => (each.target === target ? { ...each, servers: each.servers.filter((server) => !servers.includes(server)) } : each))
        .filter((each) => each.servers.length > 0)
      return json(added, 201)
    }
    if (path === '/api/suppressions/7/revoke') {
      if (refuse) return refuse
      made = made.filter((each) => each.id !== 7)
      return new Response(null, { status: 204 })
    }
    if (path === '/api/servers') return json([{ name: 'db1' }, { name: 'web1' }])
    if (path === '/api/suppressions/revoke') {
      const { ids } = JSON.parse(String(init?.body)) as { ids: number[] }
      made = made.filter((each) => !ids.includes(each.id))
      return new Response(null, { status: 204 })
    }
    if (path === '/api/models' || path === '/api/chat') return json([])
    if (path === '/api/chat/main') return json({ detail: 'There is no administrator yet' }, 404)
    throw new Error(`Unexpected request ${method} ${path}`)
  })
  vi.stubGlobal('fetch', fetch)
  return fetch
}

function sent(fetch: ReturnType<typeof serve>) {
  return fetch.mock.calls.filter(([, init]) => init?.method === 'POST').map(([path, init]) => [path, JSON.parse(String(init?.body))])
}

function show(ui: React.ReactNode) {
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>{ui}</QueryClientProvider>)
}

async function row(list: string, target: string) {
  return within(await screen.findByRole('region', { name: list })).findByRole('listitem', { name: target })
}

const inForce = (target: string) => row('무시됨', target)
/** What is left on every server is read only once asked for. */
async function openList() {
  const button = screen.queryByRole('button', { name: '여러 서버에서 무시하거나 심각도 낮추기' })
  if (button) await userEvent.click(button)
}
async function open(target: string) {
  await openList()
  return row('무시할 수 있는 결과', target)
}

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  window.location.hash = ''
})

it('shows what is hidden, where, why, until when and by whom', async () => {
  serve()
  show(<SuppressionsPage />)
  const hidden = await inForce('CVE-2026-1')
  expect(hidden).toHaveTextContent('db1')
  // The reason is text, never HTML.
  expect(within(hidden).getByText('<b>No</b> fix yet')).toBeInTheDocument()
  expect(hidden).toHaveTextContent(formatDate(HIDDEN.expires_at, 'ko'))
  expect(hidden).toHaveTextContent('2027년')
  expect(hidden).toHaveTextContent('kim')
})

it('hides a result only on the servers picked, with a reason and a date', async () => {
  const fetch = serve()
  show(<SuppressionsPage />)
  const user = userEvent.setup()
  const result = await open('CVE-2026-2')
  await user.click(within(result).getByText('무시하기'))
  const submit = within(result).getByRole('button', { name: '무시' })
  await user.type(within(result).getByLabelText('사유'), ' Not reachable ')
  // No server is picked until someone picks one.
  expect(submit).toBeDisabled()
  await user.click(within(result).getByLabelText('web1'))
  const days = within(result).getByLabelText('기간(일)')
  for (const wrong of ['91', '0', '1.5']) {
    await user.clear(days)
    await user.type(days, wrong)
    expect(submit).toBeDisabled()
    expect(days).toHaveAccessibleDescription('1일에서 90일까지 정할 수 있습니다.')
  }
  await user.clear(days)
  await user.type(days, '90')
  await user.click(submit)

  await screen.findByText(/CVE-2026-2을\(를\) web1에서 무시했습니다/)
  expect(sent(fetch)).toEqual([
    ['/api/suppressions', { kind: 'advisory', target: 'CVE-2026-2', servers: ['web1'], reason: 'Not reachable', days: 90 }],
  ])
  expect(await inForce('CVE-2026-2')).toHaveTextContent('web1')
  await waitFor(async () => expect(await open('CVE-2026-2')).not.toHaveTextContent('web1'))
})

it('asks once more before a malicious package is hidden', async () => {
  const fetch = serve()
  const confirm = vi.mocked(askConfirm).mockResolvedValue(false)
  show(<SuppressionsPage />)
  const user = userEvent.setup()
  const result = await open('MAL-2026-1')
  expect(result).toHaveTextContent('악성 패키지')
  await user.click(within(result).getByText('무시하기'))
  await user.type(within(result).getByLabelText('사유'), 'A test package')
  await user.click(within(result).getByRole('button', { name: '무시' }))
  expect(confirm).toHaveBeenCalledOnce()
  expect(sent(fetch)).toEqual([])
})

it('ends a suppression after asking, and says it will be told again', async () => {
  const fetch = serve()
  const confirm = vi.mocked(askConfirm).mockResolvedValueOnce(false).mockResolvedValue(true)
  show(<SuppressionsPage />)
  const user = userEvent.setup()
  const revoke = within(await inForce('CVE-2026-1')).getByRole('button', { name: 'CVE-2026-1 무시 취소' })
  await user.click(revoke)
  expect(sent(fetch)).toEqual([])
  expect(confirm.mock.calls[0][0]).toContain('한 번 다시 알립니다')
  await user.click(revoke)
  expect(await screen.findByText('무시한 결과가 없습니다.')).toBeInTheDocument()
  expect(sent(fetch)).toEqual([['/api/suppressions/7/revoke', {}]])
  expect(screen.getByText(/CVE-2026-1 무시를 취소했습니다/).closest('[role=status]')).toHaveFocus()
})

it('says why a result was not hidden, and keeps what was written', async () => {
  serve({ refuse: json({ detail: 'Not open', code: 'suppression_not_open' }, 409) })
  show(<SuppressionsPage />)
  const user = userEvent.setup()
  const result = await open('telnet')
  await user.click(within(result).getByText('무시하기'))
  // The only server is the one meant, so it is not asked.
  expect(within(result).queryByRole('checkbox')).not.toBeInTheDocument()
  await user.type(within(result).getByLabelText('사유'), 'Lab')
  await user.click(within(result).getByRole('button', { name: '무시' }))
  expect(await within(result).findByRole('alert')).toHaveTextContent('이미 무시한 서버가 있습니다')
  expect(within(result).getByLabelText('사유')).toHaveValue('Lab')
})

it('finds a result among many by its id, package or server', async () => {
  const many = Array.from({ length: RESULT_PAGE + 5 }, (_, i) => ({ ...OPEN, target: `CVE-2025-${1000 + i}`, packages: [i === 52 ? 'zlib1g' : 'curl'] }))
  serve({ hidden: [], open: many })
  show(<SuppressionsPage />)
  const user = userEvent.setup()
  await openList()
  const list = await screen.findByRole('region', { name: '무시할 수 있는 결과' })
  await within(list).findByText('CVE-2025-1000')
  expect(within(list).getAllByRole('listitem')).toHaveLength(RESULT_PAGE)
  await user.click(within(list).getByRole('button', { name: '더 보기' }))
  expect(within(list).getAllByRole('listitem')).toHaveLength(RESULT_PAGE + 5)
  await user.type(within(list).getByRole('searchbox'), 'ZLIB')
  expect(within(list).getAllByRole('listitem')).toHaveLength(1)
  expect(within(list).getByText('CVE-2025-1052')).toBeInTheDocument()
})

it('says so when a list cannot be read', async () => {
  vi.stubGlobal('fetch', vi.fn(async () => json({ detail: 'x', code: 'database_unavailable' }, 503)))
  show(<SuppressionsPage />)
  await waitFor(() => expect(screen.getAllByRole('alert')).toHaveLength(2))
  expect(screen.queryByText('무시한 결과가 없습니다.')).not.toBeInTheDocument()
})

it('opens from the sidebar for administrators only', async () => {
  serve()
  window.location.hash = '#/suppressions'
  show(<ChatApp admin={false} />)
  await waitFor(() => expect(screen.queryByRole('heading', { name: '무시한 결과' })).not.toBeInTheDocument())
  expect(screen.queryByRole('button', { name: '무시한 결과' })).not.toBeInTheDocument()
  window.location.hash = ''
  show(<ChatApp />)
  await userEvent.click(await screen.findByRole('button', { name: '무시한 결과' }))
  expect(await screen.findByRole('heading', { name: '무시한 결과', level: 1 })).toBeInTheDocument()
  expect(window.location.hash).toBe('#/suppressions')
})

it('lowers a severity only downwards, on the servers picked, and gives it back', async () => {
  const fetch = serve()
  vi.mocked(askConfirm).mockResolvedValue(true)
  show(<SuppressionsPage />)
  const user = userEvent.setup()
  const result = await open('CVE-2026-2')
  expect(result).toHaveTextContent('높음')
  await user.click(within(result).getByText('심각도 낮추기'))
  const to = within(result).getByLabelText('낮출 심각도')
  expect(within(to).getAllByRole('option').map((each) => each.textContent)).toEqual(['보통', '낮음'])
  await user.selectOptions(to, '낮음')
  await user.type(within(result).getByLabelText('사유'), 'Not reachable')
  const submit = within(result).getByRole('button', { name: '낮추기' })
  expect(submit).toBeDisabled()
  await user.click(within(result).getByLabelText('web1'))
  await user.click(submit)
  const lowered = await row('심각도를 낮춘 취약점', 'CVE-2026-2')
  expect(lowered).toHaveTextContent('낮음 (관리자가 높음에서 낮춤)')
  expect(sent(fetch)).toEqual([
    [
      '/api/suppressions/lowered',
      { severity: 'low', lowered_from: 'high', target: 'CVE-2026-2', servers: ['web1'], reason: 'Not reachable', days: 30 },
    ],
  ])
  await user.click(within(lowered).getByRole('button', { name: 'CVE-2026-2 심각도 되돌리기' }))
  expect(await screen.findByText('CVE-2026-2 심각도를 원래대로 되돌렸습니다.')).toBeInTheDocument()
})

it('does not offer to lower what is not rated, malicious or a check', async () => {
  serve()
  show(<SuppressionsPage />)
  expect(await open('MAL-2026-1')).not.toHaveTextContent('심각도')
  expect(await open('telnet')).not.toHaveTextContent('심각도')
})

it('shows what one decision hid as one row, ends all of it at once, and puts what ends first on top (AGT-04)', async () => {
  const soon = new Date(Date.now() + 2 * 24 * 60 * 60 * 1000).toISOString()
  const late = new Date(Date.now() + 40 * 24 * 60 * 60 * 1000).toISOString()
  const one = (id: number, target: string, rest = {}) => ({ ...HIDDEN, id, target, expires_at: soon, servers: ['db1', 'web1'], ...rest })
  const fetch = serve({ hidden: [{ ...HIDDEN, expires_at: late }, one(1, 'CVE-A'), one(2, 'CVE-B'), one(3, 'CVE-C', { reason: 'other' })] })
  show(<SuppressionsPage />)
  vi.mocked(askConfirm).mockResolvedValue(true)
  const user = userEvent.setup()
  const both = await inForce('CVE-A 외 1개')
  const list = () => within(screen.getByRole('region', { name: '무시됨' }))
  expect(list().getAllByRole('listitem').map((each) => each.getAttribute('aria-label'))).toEqual(['CVE-A 외 1개', 'CVE-C', 'CVE-2026-1'])
  expect(screen.getByRole('button', { name: '7일 안에 끝남 2' })).toBeInTheDocument()
  expect(screen.getByRole('button', { name: '모든 서버에서 무시 2' })).toBeInTheDocument()
  await user.click(within(both).getByRole('button', { name: /모두 보기/ }))
  expect(both).toHaveTextContent('CVE-A, CVE-B')

  await user.click(within(both).getByRole('button', { name: 'CVE-A 외 1개 무시 취소' }))
  await vi.waitFor(() => expect(list().queryByRole('listitem', { name: 'CVE-A 외 1개' })).toBeNull())
  expect(sent(fetch)).toEqual([['/api/suppressions/revoke', { ids: [1, 2] }]])
  // Another decision made at the same moment stays.
  expect(list().getByRole('listitem', { name: 'CVE-C' })).toBeInTheDocument()
})
