import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { CheckTrial, DraftSummary } from '../api/client'
import { ChatApp } from '../chat/ChatApp'
import { formatTime } from '../chat/resultText'
import { DraftsPage } from './DraftsPage'

const AUTO: DraftSummary = {
  name: 'auto-CVE-2026-1',
  version: 1,
  advisories: ['CVE-2026-1', 'GHSA-1'],
  written_at: '2026-12-21T05:00:00Z',
  written_by: null,
  needed: true,
  verdicts: { ok: 1, vulnerable: 2 },
}
const ASKED: DraftSummary = {
  name: 'ports',
  version: 3,
  advisories: [],
  written_at: '2026-12-20T05:00:00Z',
  written_by: 'kim',
  needed: false,
  verdicts: {},
}
const SOURCE = '// <b>Only</b> with the module\nfact("telnet.open")'

function trial(server: string, byCode: boolean): CheckTrial {
  return {
    result: { server, check: AUTO.name, status: 'vulnerable', detail: '', unknown: null, version: 1 },
    applies: true,
    collected_at: '2026-12-21T04:00:00Z',
    tried_at: '2026-12-21T05:00:00Z',
    by_code: byCode,
  }
}

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status })
}

/** A fake server with the drafts given, which tries and decides on them as the API does. */
function serve(drafts: DraftSummary[] = [AUTO, ASKED], refuse?: Response) {
  let list = drafts
  const trials: Record<string, CheckTrial[]> = { [AUTO.name]: [trial('web1', true)] }
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET'
    if (path === '/api/checks/drafts' && method === 'GET') return json(list)
    if (path === '/api/servers') return json([{ name: 'web1' }, { name: 'db1' }])
    const one = /^\/api\/checks\/([^/]+)\/(\d+)(?:\/(\w+))?$/.exec(path)
    const draft = one && list.find((d) => d.name === one[1] && d.version === Number(one[2]))
    if (one && draft) {
      const seen = (trials[draft.name] ??= [])
      if (one[3] === 'trials') return json({ needed: draft.needed, trials: seen })
      if (one[3] === 'try') {
        const { server } = JSON.parse(String(init?.body))
        const run = trial(server, false)
        trials[draft.name] = [...seen.filter((s) => s.result.server !== server), run]
        list = list.map((d) => (d === draft ? { ...d, needed: false, verdicts: { vulnerable: 3 } } : d))
        return json(run)
      }
      if (one[3] === 'activate' || one[3] === 'dismiss') {
        if (refuse) return refuse
        list = list.filter((d) => d !== draft)
        return json({})
      }
      const { name, version, advisories } = draft
      return json({ name, version, advisories, author: 'model', activation: 'draft', source: SOURCE, replaces: null, unusual_characters: [], examples: [] })
    }
    if (path === '/api/models' || path === '/api/chat') return json([])
    if (path === '/api/chat/main') return json({ detail: 'There is no administrator yet' }, 404)
    throw new Error(`Unexpected request ${method} ${path}`)
  })
  vi.stubGlobal('fetch', fetch)
  return fetch
}

function calls(fetch: ReturnType<typeof serve>, method: string, path: string) {
  return fetch.mock.calls.filter(([p, init]) => p === path && (init?.method ?? 'GET') === method)
}

function show(ui: React.ReactNode) {
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>{ui}</QueryClientProvider>)
}

/** Opens a draft, and gives back its row once the card is there. */
async function review(user: ReturnType<typeof userEvent.setup>, name: string) {
  const row = await screen.findByRole('listitem', { name })
  await user.click(within(row).getByText('내용 보고 정하기'))
  await within(row).findByRole('heading', { level: 3 })
  return row
}

afterEach(() => {
  vi.unstubAllGlobals()
  window.history.replaceState(null, '', '/')
})

it('shows the drafts to administrators only (WEB-01, AGT-04)', async () => {
  const fetch = serve()
  window.history.replaceState(null, '', '/#/drafts')
  show(<ChatApp user={{ login: 'kim', admin: false }} admin={false} />)
  expect(await screen.findByRole('button', { name: '새 대화' })).toBeInTheDocument()
  expect(screen.queryByRole('heading', { name: '점검 초안', level: 1 })).toBeNull()
  expect(screen.queryByRole('button', { name: '점검 초안' })).toBeNull()
  expect(fetch.mock.calls.some(([path]) => path.startsWith('/api/checks'))).toBe(false)
})

it('opens from the sidebar for an administrator', async () => {
  serve()
  show(<ChatApp user={{ login: 'admin', admin: true }} admin />)
  await userEvent.click(await screen.findByRole('button', { name: '점검 초안' }))
  expect(await screen.findByRole('heading', { name: '점검 초안', level: 1 })).toBeInTheDocument()
  expect(window.location.hash).toBe('#/drafts')
  expect(await screen.findByRole('listitem', { name: 'auto-CVE-2026-1 1판' })).toBeInTheDocument()
})

it('tells of each draft what it is about, what it made of the servers and who asked for it (AGT-05)', async () => {
  const fetch = serve()
  show(<DraftsPage />)
  const auto = within(await screen.findByRole('listitem', { name: 'auto-CVE-2026-1 1판' }))
  expect(auto.getByText('CVE-2026-1').tagName).toBe('CODE')
  expect(auto.getByText('GHSA-1')).toBeInTheDocument()
  expect(auto.getByText('취약 2, 양호 1')).toBeInTheDocument()
  expect(auto.getByText('없음(자동 작성)')).toBeInTheDocument()
  expect(auto.getByText('돌려 보기 전')).toBeInTheDocument()
  expect(auto.getByText(formatTime(AUTO.written_at, 'ko'))).toBeInTheDocument()
  const asked = within(screen.getByRole('listitem', { name: 'ports 3판' }))
  expect(asked.getByText('kim')).toBeInTheDocument()
  expect(asked.getByText('없음(설정만 봄)')).toBeInTheDocument()
  expect(asked.getByText('아직 없음')).toBeInTheDocument()
  expect(asked.getByText('돌려 봄')).toBeInTheDocument()
  // Nothing of a draft is read before it is opened.
  expect(fetch.mock.calls.map(([path]) => path)).toEqual(['/api/checks/drafts'])
})

it('applies a draft only after an administrator tried it, and takes it off the list (SRV-04)', async () => {
  const user = userEvent.setup()
  const fetch = serve()
  show(<DraftsPage />)
  const row = await review(user, 'auto-CVE-2026-1 1판')
  // The source is text, whatever is in it (SEC-06).
  expect(row).toHaveTextContent('// <b>Only</b> with the module')
  expect(row.querySelector('b')).toBeNull()
  // That code ran it is told, and does not open the activation.
  expect(await within(row).findByText(/점검을 자동으로 쓸 때 한 번 돌려 본 판정입니다/)).toBeInTheDocument()
  expect(within(row).getByRole('button', { name: '모든 서버에 적용' })).toBeDisabled()

  await user.selectOptions(within(row).getByLabelText('서버'), 'db1')
  await user.click(within(row).getByRole('button', { name: '돌려 보기' }))
  // The row tells it too, and stays open.
  expect(await within(row).findByText('취약 3')).toBeInTheDocument()
  expect(within(row).getByText('돌려 봄')).toBeInTheDocument()
  await waitFor(() => expect(within(row).getByRole('button', { name: 'db1에 적용' })).toBeEnabled())
  await user.click(within(row).getByRole('button', { name: 'db1에 적용' }))

  const said = screen.getByRole('status')
  await waitFor(() => expect(said).toHaveTextContent('auto-CVE-2026-1 1판을 db1에 적용했습니다.'))
  await waitFor(() => expect(screen.queryByRole('listitem', { name: 'auto-CVE-2026-1 1판' })).toBeNull())
  expect(said).toHaveFocus()
  expect(screen.getByRole('listitem', { name: 'ports 3판' })).toBeInTheDocument()
  const [[, sent]] = calls(fetch, 'POST', '/api/checks/auto-CVE-2026-1/1/activate')
  expect(JSON.parse(String(sent?.body))).toEqual({ server: 'db1' })
})

it('dismisses a draft without trying it', async () => {
  const user = userEvent.setup()
  const fetch = serve([AUTO])
  show(<DraftsPage />)
  const row = await review(user, 'auto-CVE-2026-1 1판')
  await user.click(within(row).getByRole('button', { name: 'Dismiss' }))
  expect(await screen.findByText('결정을 기다리는 초안이 없습니다.')).toBeInTheDocument()
  expect(screen.getByRole('status')).toHaveTextContent('auto-CVE-2026-1 1판을 적용하지 않기로 했습니다.')
  expect(calls(fetch, 'POST', '/api/checks/auto-CVE-2026-1/1/dismiss')).toHaveLength(1)
})

it('keeps the draft and says why when the server refuses', async () => {
  const user = userEvent.setup()
  serve([ASKED], json({ detail: 'No administrator has seen its verdict', code: 'check_not_tried' }, 400))
  show(<DraftsPage />)
  const row = await review(user, 'ports 3판')
  const apply = within(row).getByRole('button', { name: '모든 서버에 적용' })
  await waitFor(() => expect(apply).toBeEnabled())
  await user.click(apply)
  expect(await within(row).findByRole('alert')).toHaveTextContent('아직 어느 서버에서도 돌려 보지 않았습니다')
  expect(screen.getByRole('status')).toBeEmptyDOMElement()
})

it('says when the drafts cannot be read', async () => {
  vi.stubGlobal('fetch', vi.fn(async () => json({ detail: 'Try again later', code: 'database_unavailable' }, 503)))
  show(<DraftsPage />)
  expect(await screen.findByRole('alert')).toHaveTextContent('초안을 읽지 못했습니다.')
})
