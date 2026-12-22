import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { CheckTrial, DraftSummary, InUseSummary } from '../api/client'
import { ChatApp } from '../chat/ChatApp'
import { formatTime } from '../chat/resultText'
import { ChecksPage } from './ChecksPage'
import { askConfirm } from '../common/askConfirm'

vi.mock('../common/askConfirm', () => ({ askConfirm: vi.fn(async () => true) }))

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
const NEWER: InUseSummary = { name: 'telnet', version: 2, author: 'model', advisories: ['CVE-2026-2'], servers: ['web1'], found_on: [],
 replaced: {} }
const OLDER: InUseSummary = { ...NEWER, version: 1, servers: ['db1'], replaced: { web1: 2 } }
const HOUSE: InUseSummary = { ...NEWER, name: 'house', version: 4, author: 'admin', advisories: [], servers: ['db1', 'web1'] }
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

/**
 * A fake server with the drafts and the checks in use given. It tries and decides on the drafts as
 * the API does. A check in use is `untried` if no administrator ran it, and once one is turned off
 * or applied to more servers the list is `after`.
 */
function serve(
  drafts: DraftSummary[] = [AUTO, ASKED],
  refuse?: Response,
  { inUse = [], after = [], untried = false }: { inUse?: InUseSummary[]; after?: InUseSummary[]; untried?: boolean } = {},
) {
  let list = drafts
  let used = inUse
  const trials: Record<string, CheckTrial[]> = { [AUTO.name]: [trial('web1', true)] }
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET'
    if (path === '/api/checks/drafts' && method === 'GET') return json(list)
    if (path === '/api/checks/in-use') return json(used)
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
    const applied = one && inUse.find((c) => c.name === one[1] && c.version === Number(one[2]))
    if (one && applied) {
      if (one[3] === 'trials') return json({ needed: untried, trials: [] })
      if (one[3] === 'deactivate' || one[3] === 'activate') {
        if (refuse) return refuse
        used = after
        return json({})
      }
      const { name, version, author, advisories } = applied
      return json({ name, version, advisories, author, activation: 'active', source: SOURCE, replaces: null, unusual_characters: [], examples: [] })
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

it('shows the checks to administrators only (WEB-01, AGT-04)', async () => {
  const fetch = serve()
  window.history.replaceState(null, '', '/#/checks')
  show(<ChatApp user={{ login: 'kim', admin: false }} admin={false} />)
  expect(await screen.findByRole('button', { name: '새 대화' })).toBeInTheDocument()
  expect(screen.queryByRole('heading', { name: '점검 규칙', level: 1 })).toBeNull()
  expect(screen.queryByRole('button', { name: '점검 규칙' })).toBeNull()
  expect(fetch.mock.calls.some(([path]) => path.startsWith('/api/checks'))).toBe(false)
})

it('opens from the sidebar for an administrator', async () => {
  serve()
  show(<ChatApp user={{ login: 'admin', admin: true }} admin />)
  await userEvent.click(await screen.findByRole('button', { name: '점검 규칙' }))
  expect(await screen.findByRole('heading', { name: '점검 규칙', level: 1 })).toBeInTheDocument()
  expect(window.location.hash).toBe('#/checks')
  expect(await screen.findByRole('listitem', { name: 'auto-CVE-2026-1 1버전' })).toBeInTheDocument()
})

it('tells of each draft what it is about, what it made of the servers and who asked for it (AGT-05)', async () => {
  const fetch = serve()
  show(<ChecksPage />)
  const auto = within(await screen.findByRole('listitem', { name: 'auto-CVE-2026-1 1버전' }))
  expect(auto.getByText('CVE-2026-1').tagName).toBe('CODE')
  expect(auto.getByText('GHSA-1')).toBeInTheDocument()
  expect(auto.getByText('취약 2, 양호 1')).toBeInTheDocument()
  expect(auto.getByText('없음(자동 작성)')).toBeInTheDocument()
  expect(auto.getByText('돌려 보기 전')).toBeInTheDocument()
  expect(auto.getByText(formatTime(AUTO.written_at, 'ko'))).toBeInTheDocument()
  const asked = within(screen.getByRole('listitem', { name: 'ports 3버전' }))
  expect(asked.getByText('kim')).toBeInTheDocument()
  expect(asked.getByText('없음(설정만 봄)')).toBeInTheDocument()
  expect(asked.getByText('아직 없음')).toBeInTheDocument()
  expect(asked.getByText('돌려 봄')).toBeInTheDocument()
  // Nothing of a draft is read before it is opened.
  expect(fetch.mock.calls.map(([path]) => path)).toEqual(['/api/checks/drafts', '/api/checks/in-use'])
})

it('applies a draft only after an administrator tried it, and takes it off the list (SRV-04)', async () => {
  const user = userEvent.setup()
  const fetch = serve()
  show(<ChecksPage />)
  const row = await review(user, 'auto-CVE-2026-1 1버전')
  // The source is text, whatever is in it (SEC-06).
  expect(row).toHaveTextContent('// <b>Only</b> with the module')
  expect(row.querySelector('b')).toBeNull()
  // That code ran it is told, and does not open the activation.
  expect(await within(row).findByText(/점검을 자동으로 쓸 때 코드가 한 번 돌려 본 판정입니다/)).toBeInTheDocument()
  expect(within(row).getByRole('button', { name: '모든 서버에 적용' })).toBeDisabled()

  await user.selectOptions(within(row).getByLabelText('서버'), 'db1')
  await user.click(within(row).getByRole('button', { name: '돌려 보기' }))
  // The row tells it too, and stays open.
  expect(await within(row).findByText('취약 3')).toBeInTheDocument()
  expect(within(row).getByText('돌려 봄')).toBeInTheDocument()
  await waitFor(() => expect(within(row).getByRole('button', { name: 'db1에 적용' })).toBeEnabled())
  await user.click(within(row).getByRole('button', { name: 'db1에 적용' }))

  const [said] = screen.getAllByRole('status')
  await waitFor(() => expect(said).toHaveTextContent('auto-CVE-2026-1 1버전을 db1에 적용했습니다.'))
  await waitFor(() => expect(screen.queryByRole('listitem', { name: 'auto-CVE-2026-1 1버전' })).toBeNull())
  expect(said).toHaveFocus()
  expect(screen.getByRole('listitem', { name: 'ports 3버전' })).toBeInTheDocument()
  const [[, sent]] = calls(fetch, 'POST', '/api/checks/auto-CVE-2026-1/1/activate')
  expect(JSON.parse(String(sent?.body))).toEqual({ server: 'db1' })
})

it('dismisses a draft without trying it', async () => {
  const user = userEvent.setup()
  const fetch = serve([AUTO])
  show(<ChecksPage />)
  const row = await review(user, 'auto-CVE-2026-1 1버전')
  await user.click(within(row).getByRole('button', { name: '적용하지 않기' }))
  expect(await screen.findByText('결정을 기다리는 초안이 없습니다.')).toBeInTheDocument()
  expect(screen.getAllByRole('status')[0]).toHaveTextContent('auto-CVE-2026-1 1버전을 적용하지 않기로 했습니다.')
  expect(calls(fetch, 'POST', '/api/checks/auto-CVE-2026-1/1/dismiss')).toHaveLength(1)
})

it('keeps the draft and says why when the server refuses', async () => {
  const user = userEvent.setup()
  serve([ASKED], json({ detail: 'No administrator has seen its verdict', code: 'check_not_tried' }, 400))
  show(<ChecksPage />)
  const row = await review(user, 'ports 3버전')
  const apply = within(row).getByRole('button', { name: '모든 서버에 적용' })
  await waitFor(() => expect(apply).toBeEnabled())
  await user.click(apply)
  expect(await within(row).findByRole('alert')).toHaveTextContent('아직 어느 서버에서도 돌려 보지 않았습니다')
  for (const said of screen.getAllByRole('status')) expect(said).toBeEmptyDOMElement()
})

it('says when the lists cannot be read', async () => {
  vi.stubGlobal('fetch', vi.fn(async () => json({ detail: 'Try again later', code: 'database_unavailable' }, 503)))
  show(<ChecksPage />)
  await waitFor(() => expect(screen.getAllByRole('alert')).toHaveLength(2))
  const [drafts, inUse] = screen.getAllByRole('alert')
  expect(drafts).toHaveTextContent('초안을 읽지 못했습니다.')
  expect(inUse).toHaveTextContent('점검을 읽지 못했습니다.')
})

/** Opens a check in use, and gives back its row once its source is there. */
async function manage(user: ReturnType<typeof userEvent.setup>, name: string) {
  const row = await screen.findByRole('listitem', { name })
  await user.click(within(row).getByText(/^내용 보/))
  await within(row).findByRole('article', { name })
  return row
}

it('tells where each check is used, and where a newer version is (SRV-04)', async () => {
  const user = userEvent.setup()
  serve([], undefined, { inUse: [HOUSE, NEWER, OLDER] })
  show(<ChecksPage />)
  const older = await screen.findByRole('listitem', { name: 'telnet 1버전' })
  expect(within(older).getByText('쓰는 서버').nextElementSibling).toHaveTextContent(/^db1$/)
  expect(within(older).getByText('더 새 버전을 쓰는 서버').nextElementSibling).toHaveTextContent('web1(2버전)')
  expect(within(screen.getByRole('listitem', { name: 'telnet 2버전' })).queryByText('더 새 버전을 쓰는 서버')).toBeNull()
  // An administrator's own is always used: there is nothing to turn off.
  const house = await manage(user, 'house 4버전')
  expect(within(house).getByText('관리자가 씀')).toBeInTheDocument()
  expect(house).toHaveTextContent('// <b>Only</b> with the module')
  expect(house.querySelector('b')).toBeNull()
  expect(within(house).queryByRole('button', { name: /끄기|적용|돌려 보기/ })).toBeNull()
})

it('asks before turning a check off, and tells which version is used instead', async () => {
  const user = userEvent.setup()
  const confirm = vi.mocked(askConfirm).mockResolvedValue(false)
  const fetch = serve([], undefined, { inUse: [NEWER, OLDER], after: [{ ...OLDER, servers: ['db1', 'web1'], replaced: {} }] })
  show(<ChecksPage />)
  const row = await manage(user, 'telnet 2버전')
  const off = within(row).getByRole('button', { name: 'web1에서 끄기' })
  await user.click(off)
  // The older version is active there too, and comes back.
  expect(confirm).toHaveBeenCalledWith(expect.stringContaining('telnet 2버전을 web1에서 끌까요?'), expect.any(String))
  expect(confirm).toHaveBeenCalledWith(expect.stringContaining('그 버전을 다시 씁니다: web1 1버전.'), expect.any(String))
  expect(calls(fetch, 'POST', '/api/checks/telnet/2/deactivate')).toHaveLength(0)

  confirm.mockResolvedValue(true)
  await user.click(off)
  await waitFor(() => expect(screen.queryByRole('listitem', { name: 'telnet 2버전' })).toBeNull())
  const said = screen.getAllByRole('status')[1]
  expect(said).toHaveTextContent('telnet 2버전을 web1에서 껐습니다. 적용한 서버가 없어서 초안으로 돌아갔습니다.')
  expect(said).toHaveTextContent('그 버전을 다시 씁니다: web1 1버전.')
  expect(said).toHaveFocus()
  const [[, sent]] = calls(fetch, 'POST', '/api/checks/telnet/2/deactivate')
  expect(JSON.parse(String(sent?.body))).toEqual({ server: 'web1' })
  // What was turned off is a draft again.
  await waitFor(() => expect(calls(fetch, 'GET', '/api/checks/drafts')).toHaveLength(2))
})

it('turns a check off on every server at once, and applies no more of one with a newer version', async () => {
  const user = userEvent.setup()
  const confirm = vi.mocked(askConfirm).mockResolvedValue(true)
  const fetch = serve([], undefined, { inUse: [NEWER, OLDER], after: [NEWER] })
  show(<ChecksPage />)
  const row = await manage(user, 'telnet 1버전')
  expect(within(row).getByText('더 새 2버전을 씁니다')).toBeInTheDocument()
  expect(within(row).getByText(/다른 서버에는 그 버전을 적용해 주세요/)).toBeInTheDocument()
  expect(within(row).queryByRole('button', { name: /적용$/ })).toBeNull()
  await user.click(within(row).getByRole('button', { name: '모든 서버에서 끄기' }))
  await waitFor(() => expect(screen.queryByRole('listitem', { name: 'telnet 1버전' })).toBeNull())
  // Nothing older is under it.
  expect(confirm).toHaveBeenCalledWith('telnet 1버전을 모든 서버에서 끌까요? 정기 판정과 알림에서 빠집니다.', expect.any(String))
  const [[, sent]] = calls(fetch, 'POST', '/api/checks/telnet/1/deactivate')
  expect(JSON.parse(String(sent?.body))).toEqual({})
})

it('applies a check in use to one more server', async () => {
  const user = userEvent.setup()
  const fetch = serve([], undefined, { inUse: [NEWER], after: [{ ...NEWER, servers: ['db1', 'web1'] }] })
  show(<ChecksPage />)
  const row = await manage(user, 'telnet 2버전')
  // Only a server it is not on yet can be chosen.
  const apply = await within(row).findByRole('button', { name: 'db1에 적용' })
  expect(within(row).queryByRole('option', { name: 'web1' })).toBeNull()
  await user.click(apply)
  await waitFor(() => expect(within(row).getByText('쓰는 서버').nextElementSibling).toHaveTextContent('db1, web1'))
  expect(screen.getAllByRole('status')[1]).toHaveTextContent('telnet 2버전을 db1에 적용했습니다.')
  const [[, sent]] = calls(fetch, 'POST', '/api/checks/telnet/2/activate')
  expect(JSON.parse(String(sent?.body))).toEqual({ server: 'db1' })
  // It is on every server now.
  expect(within(row).queryByRole('button', { name: /적용$/ })).toBeNull()
})

it('tells the last decision only, as the one before may no longer be true', async () => {
  const user = userEvent.setup()
  vi.mocked(askConfirm).mockResolvedValue(true)
  serve([ASKED], undefined, { inUse: [NEWER] })
  show(<ChecksPage />)
  const draft = await review(user, 'ports 3버전')
  const apply = within(draft).getByRole('button', { name: '모든 서버에 적용' })
  await waitFor(() => expect(apply).toBeEnabled())
  await user.click(apply)
  const [drafts, inUse] = screen.getAllByRole('status')
  await waitFor(() => expect(drafts).toHaveTextContent('ports 3버전을 모든 서버에 적용했습니다.'))
  const row = await manage(user, 'telnet 2버전')
  await user.click(within(row).getByRole('button', { name: 'web1에서 끄기' }))
  await waitFor(() => expect(inUse).toHaveTextContent('telnet 2버전을 web1에서 껐습니다.'))
  expect(drafts).toBeEmptyDOMElement()
})

it('applies no more of a check nobody has tried, but turns it off', async () => {
  const user = userEvent.setup()
  serve([], undefined, { inUse: [NEWER], untried: true })
  show(<ChecksPage />)
  const row = await manage(user, 'telnet 2버전')
  expect(await within(row).findByRole('button', { name: 'db1에 적용' })).toBeDisabled()
  expect(within(row).getByRole('button', { name: '모든 서버에 적용' })).toBeDisabled()
  expect(within(row).getByText('하나 이상의 서버에서 직접 돌려 본 뒤에 적용할 수 있습니다.')).toBeInTheDocument()
  expect(within(row).getByRole('button', { name: 'web1에서 끄기' })).toBeEnabled()
})

it('keeps a check in use and says why when the server refuses to turn it off', async () => {
  const user = userEvent.setup()
  vi.mocked(askConfirm).mockResolvedValue(true)
  serve([], json({ detail: 'Try again later', code: 'database_unavailable' }, 503), { inUse: [NEWER] })
  show(<ChecksPage />)
  const row = await manage(user, 'telnet 2버전')
  await user.click(within(row).getByRole('button', { name: 'web1에서 끄기' }))
  expect(await within(row).findByRole('alert')).toHaveTextContent('결정을 저장하지 못했습니다.')
  for (const said of screen.getAllByRole('status')) expect(said).toBeEmptyDOMElement()
})
