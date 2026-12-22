import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { WorkAccountSummary } from '../api/client'
import { WorkAccount } from './WorkAccount'
import { askConfirm } from '../common/askConfirm'

vi.mock('../common/askConfirm', () => ({ askConfirm: vi.fn(async () => true) }))

const PATH = '/api/servers/web1/work-account'
const NONE: WorkAccountSummary = { user: null, authorized_key: null, unlocked: false }
const LINE = 'restrict,pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq/U0s+TnUq1Yk9zG1jWbqLzP7rB2h8kxQ4H vuln-agent-work'
const MADE: WorkAccountSummary = { user: 'fixer', authorized_key: LINE, unlocked: false }
const PASSPHRASE = 'a long passphrase'

function show(first: WorkAccountSummary) {
  let account = first
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    if (path !== PATH) throw new Error(`Unexpected request ${path}`)
    if (init?.method === 'POST') account = MADE
    if (init?.method === 'DELETE') {
      account = NONE
      return new Response(null, { status: 204 })
    }
    return new Response(JSON.stringify(account))
  })
  vi.stubGlobal('fetch', fetch)
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <WorkAccount server="web1" />
    </QueryClientProvider>,
  )
  return fetch
}

afterEach(() => vi.unstubAllGlobals())

it('registers a work account and shows only its public key (REM-01)', async () => {
  const fetch = show(NONE)
  const user = userEvent.setup()
  // Nothing is asked of the server until the panel is opened.
  expect(fetch).not.toHaveBeenCalled()
  await user.click(screen.getByText('작업 계정', { selector: 'summary' }))
  await user.type(await screen.findByLabelText('작업 계정'), 'fixer')
  await user.type(screen.getByLabelText('키를 잠글 암호'), PASSPHRASE)
  await user.type(screen.getByLabelText('암호 다시 입력'), 'another passphrase')
  await user.click(screen.getByRole('button', { name: '작업 계정 등록' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('두 암호가 다릅니다')
  expect(fetch).toHaveBeenCalledTimes(1)

  await user.clear(screen.getByLabelText('암호 다시 입력'))
  await user.type(screen.getByLabelText('암호 다시 입력'), PASSPHRASE)
  await user.click(screen.getByRole('button', { name: '작업 계정 등록' }))
  expect(await screen.findByText(LINE)).toBeInTheDocument()
  expect(screen.getByText(/^sudo -H -u fixer sh -c/)).toBeInTheDocument()
  const [, sent] = fetch.mock.calls.find(([, init]) => init?.method === 'POST')!
  expect(JSON.parse(String(sent?.body))).toEqual({ user: 'fixer', passphrase: PASSPHRASE })
  expect(document.body.innerHTML).not.toContain(PASSPHRASE)
})

it('removes a work account only after asking', async () => {
  const fetch = show(MADE)
  const confirm = vi.mocked(askConfirm).mockResolvedValue(false)
  const user = userEvent.setup()
  await user.click(screen.getByText('작업 계정', { selector: 'summary' }))
  await user.click(await screen.findByRole('button', { name: '작업 계정 삭제' }))
  expect(fetch.mock.calls.some(([, init]) => init?.method === 'DELETE')).toBe(false)
  confirm.mockResolvedValue(true)
  await user.click(screen.getByRole('button', { name: '작업 계정 삭제' }))
  expect(await screen.findByRole('button', { name: '작업 계정 등록' })).toBeInTheDocument()
})

it('starts a remediation conversation for this server, and opens it', async () => {
  show(MADE)
  const known = vi.mocked(globalThis.fetch)
  const fetch = vi.fn(async (path: string, init?: RequestInit) =>
    path === '/api/chat/work' ? new Response(JSON.stringify({ id: 'abc123' })) : known(path, init),
  )
  vi.stubGlobal('fetch', fetch)
  const user = userEvent.setup()
  await user.click(screen.getByText('작업 계정', { selector: 'summary' }))
  await user.click(await screen.findByRole('button', { name: '조치 대화 시작' }))
  await vi.waitFor(() => expect(window.location.hash).toBe('#/c/abc123'))
  const [, sent] = fetch.mock.calls.find(([path]) => path === '/api/chat/work')!
  expect(JSON.parse(String(sent?.body))).toEqual({ server: 'web1' })
  window.location.hash = ''
})
