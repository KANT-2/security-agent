import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { UserSummary } from '../api/client'
import type { ActivationRequest } from '../api/events'
import { ActivationCard } from '../chat/ActivationCard'
import { ChatApp } from '../chat/ChatApp'
import { RootRequestCard } from '../chat/RootRequestCard'
import { UsersPage } from './UsersPage'
import { askConfirm } from '../common/askConfirm'

vi.mock('../common/askConfirm', () => ({ askConfirm: vi.fn(async () => true) }))

const USERS: UserSummary[] = [
  { id: 1, login: 'admin', role: 'admin', status: 'approved', created_at: '2026-12-01T09:00:00Z', approved_at: null, can_sign_in: true },
  { id: 2, login: 'lee', role: 'user', status: 'pending', created_at: '2026-12-19T09:00:00Z', approved_at: null, can_sign_in: true },
  { id: 3, login: 'park', role: 'user', status: 'approved', created_at: '2026-11-20T09:00:00Z', approved_at: null, can_sign_in: false },
]

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status })
}

function serve() {
  let users = USERS
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    const change = /^\/api\/users\/(\d+)\/([a-z-]+)$/.exec(path)
    if (path === '/api/users') return json(users)
    if (change && change[2] === 'setup-code') return json({ login: 'park', code: 'QX7M-2KPD-W9RT-HC4N', hours: 24 })
    if (change) {
      const id = Number(change[1])
      users = users.map((u) => (u.id !== id ? u : change[2] === 'approve' ? { ...u, status: 'approved' } : { ...u, status: 'disabled' }))
      return json(users.find((u) => u.id === id))
    }
    if (path === '/api/models' || path === '/api/chat') return json([])
    if (path === '/api/chat/main') return json({ detail: 'There is no administrator yet' }, 404)
    throw new Error(`Unexpected request ${init?.method ?? 'GET'} ${path}`)
  })
  vi.stubGlobal('fetch', fetch)
  return fetch
}

function show(ui: React.ReactNode) {
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>{ui}</QueryClientProvider>)
}

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  window.history.replaceState(null, '', '/')
})

it('lets an administrator approve, disable and give setup codes (WEB-01)', async () => {
  const fetch = serve()
  show(<UsersPage me="admin" />)
  const lee = await screen.findByRole('listitem', { name: 'lee' })
  expect(lee).toHaveTextContent('승인 대기')
  expect(within(screen.getByRole('listitem', { name: 'admin' })).getByText('나')).toBeInTheDocument()
  const park = screen.getByRole('listitem', { name: 'park' })
  expect(park).toHaveTextContent('아직 비밀번호와 인증 앱을 정하지 않았습니다')

  await userEvent.click(within(lee).getByRole('button', { name: '승인' }))
  expect(await within(lee).findByText(/승인됨/)).toBeInTheDocument()

  await userEvent.click(within(park).getByRole('button', { name: '설정 코드 만들기' }))
  const shown = await screen.findByRole('status')
  expect(shown).toHaveTextContent('park에게 줄 설정 코드')
  expect(shown).toHaveTextContent('QX7M-2KPD-W9RT-HC4N')
  expect(shown).toHaveTextContent('24시간 안에')
  expect(shown).toHaveTextContent('#/set-up')

  const confirm = vi.mocked(askConfirm).mockResolvedValue(false)
  await userEvent.click(within(park).getByRole('button', { name: '사용 중지' }))
  expect(confirm).toHaveBeenCalledWith('park의 사용을 중지할까요? 지금 로그인한 곳도 바로 끝납니다.', expect.any(String))
  expect(fetch.mock.calls.some(([path]) => path === '/api/users/3/disable')).toBe(false)
  const posts = fetch.mock.calls.filter(([, init]) => init?.method === 'POST').map(([path]) => path)
  expect(posts).toEqual(['/api/users/2/approve', '/api/users/3/setup-code'])
})

it('shows the servers and users pages to administrators only', async () => {
  serve()
  window.history.replaceState(null, '', '/#/users')
  show(<ChatApp user={{ login: 'kim', admin: false }} admin={false} />)
  expect(await screen.findByRole('button', { name: '새 대화' })).toBeInTheDocument()
  expect(screen.queryByRole('heading', { name: '사용자', level: 1 })).toBeNull()
  expect(screen.queryByRole('button', { name: '서버' })).toBeNull()
  expect(screen.queryByRole('button', { name: '사용자' })).toBeNull()
})

it('opens the users page from the sidebar for an administrator', async () => {
  serve()
  show(<ChatApp user={{ login: 'admin', admin: true }} admin />)
  await userEvent.click(await screen.findByRole('button', { name: '사용자' }))
  expect(await screen.findByRole('heading', { name: '사용자', level: 1 })).toBeInTheDocument()
  expect(window.location.hash).toBe('#/users')
})

it('shows requests to ordinary users as the administrator deciding', async () => {
  const request: ActivationRequest = { id: 'a1', type: 'activation', check: 'telnet', version: 2, source: 'port 23' }
  const detail = { name: 'telnet', version: 2, author: 'model', activation: 'draft', source: 'port 23', replaces: null, advisories: [], unusual_characters: [], examples: [] }
  const fetch = vi.fn(async (_path: string) => json(detail))
  vi.stubGlobal('fetch', fetch)
  show(
    <>
      <ActivationCard request={request} decision="pending" canDecide={false} onDecide={async () => {}} />
      <RootRequestCard
        request={{ id: 'r1', type: 'root', server: 'web1', files: [{ fact: 'sshd.x', path: '/etc/ssh/sshd_config' }] }}
        decisions={{}}
        skipped={false}
        canDecide={false}
        onDecide={async () => {}}
      />
    </>,
  )
  expect(screen.getByText('관리자가 정합니다. 정하기 전까지 이 점검은 초안으로 남습니다.')).toBeInTheDocument()
  expect(screen.getByText('관리자가 정합니다')).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: /적용|돌려 보기/ })).toBeNull()
  // Verdicts of drafts are the administrator's alone: not even asked for (AGT-04).
  expect(fetch.mock.calls.map(([path]) => path)).toEqual(['/api/checks/telnet/2'])
  expect(screen.queryByRole('button', { name: /이번만|계속|거부/ })).toBeNull()
})

it('lists those who wait for an approval first', async () => {
  serve()
  show(<UsersPage me="admin" />)
  await screen.findByRole('listitem', { name: 'lee' })
  expect(screen.getAllByRole('listitem').map((row) => row.getAttribute('aria-label'))).toEqual(['lee', 'admin', 'park'])
})
