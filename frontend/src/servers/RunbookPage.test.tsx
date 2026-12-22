import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { RunbookCommandView, RunbookList, RunbookView, WorkCommandSummary } from '../api/client'
import { RunbookPage } from './RunbookPage'

const UPGRADE: RunbookCommandView = { position: 0, kind: 'upgrade', text: 'sudo -n apt-get update', held: null, latest: null }
const ROLLBACK: RunbookCommandView = { position: 1, kind: 'rollback', text: 'sudo apt-get install BINARY_PACKAGE=1', held: 'fill_in', latest: null }
const LIST: RunbookList = {
  vulnerabilities: [{ advisory_id: 'CVE-2026-1', packages: ['openssl'], malicious: false, fixable: true, suppressed: false }],
  unsettled: null,
}
const BOOK: RunbookView = {
  advisory_id: 'CVE-2026-1',
  server: 'web1',
  malicious: false,
  steps: [{ package: 'openssl', installed_version: '1', fixed_version: '2', notes: ['Look at <b>this</b>'], commands: [UPGRADE, ROLLBACK] }],
  restart: [],
  restart_notes: [],
  response: [],
}
const COMMAND: WorkCommandSummary = {
  id: 7, server: 'web1', account: 'fixer', command: UPGRADE.text, reason: 'CVE-2026-1: upgrade openssl', proposed_at: '2026-12-22T01:00:00Z',
  state: 'waiting', unusual: [], long_gap: false, overdue: false, decided_by: null, decided_at: null, exit_code: null, ended_at: null, from_runbook: true,
}

function show(list: RunbookList = LIST) {
  let command = COMMAND
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    const json = (body: unknown) => new Response(JSON.stringify(body))
    if (path === '/api/servers/web1/work-account') return json({ user: 'fixer', authorized_key: null, unlocked: true })
    if (path === '/api/servers/web1/runbooks') return json(list)
    if (path === '/api/chat/work') return json({ id: 'c9' })
    if (path === '/api/servers/web1/runbook?advisory_id=CVE-2026-1') return json(BOOK)
    if (path === '/api/servers/web1/runbook/commands' && init?.method === 'POST') return json(command)
    if (path === '/api/commands/7/run') command = { ...COMMAND, state: 'finished', exit_code: 0 }
    if (path === '/api/commands/7/output') return json({ text: 'Reading lists', cut: false, most_sent: 100 })
    if (path.startsWith('/api/commands/7')) return json(command)
    throw new Error(`Unexpected request ${path}`)
  })
  vi.stubGlobal('fetch', fetch)
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RunbookPage server="web1" />
    </QueryClientProvider>,
  )
  return fetch
}

const posts = (fetch: ReturnType<typeof show>) => fetch.mock.calls.filter(([, init]) => init?.method === 'POST')

afterEach(() => vi.unstubAllGlobals())

it('prepares a command, and runs it only after the approval, with nothing to send to a model (REM-01)', async () => {
  const fetch = show()
  const user = userEvent.setup()
  await user.click(await screen.findByText('CVE-2026-1'))
  await user.click(await screen.findByRole('button', { name: '실행 준비' }))
  expect(await screen.findByRole('button', { name: '실행' })).toBeInTheDocument()
  expect(screen.getByText('작업 지시서의 명령:')).toBeInTheDocument()
  expect(posts(fetch).map(([path]) => path)).toEqual(['/api/servers/web1/runbook/commands'])
  expect(JSON.parse(String(posts(fetch)[0][1]?.body))).toEqual({ advisory_id: 'CVE-2026-1', position: 0, text: UPGRADE.text })
  // While it waits there is one to decide on, not another to prepare.
  expect(screen.queryByRole('button', { name: '다시 준비' })).toBeNull()

  await user.click(screen.getByRole('button', { name: '실행' }))
  expect((await screen.findByLabelText('명령의 출력')).textContent).toBe('Reading lists')
  expect(screen.queryByRole('button', { name: '보내기' })).toBeNull()
  expect(screen.getByRole('button', { name: '다시 준비' })).toBeInTheDocument()
})

it('only shows a command that cannot run from here, with why, and notes as text (SEC-06)', async () => {
  show()
  await userEvent.click(await screen.findByText('CVE-2026-1'))
  expect(await screen.findByText(ROLLBACK.text)).toBeInTheDocument()
  expect(screen.getByText(/BINARY_PACKAGE를 실제 패키지 이름으로/)).toBeInTheDocument()
  expect(screen.getAllByRole('button', { name: '실행 준비' })).toHaveLength(1)
  expect(screen.getByText('Look at <b>this</b>')).toBeInTheDocument()
})

it('does not let an empty list pass for a safe server (CHK-04)', async () => {
  show({ vulnerabilities: [], unsettled: 'incomplete' })
  expect(await screen.findByText(/아직 다 점검하지 못했습니다\(일부만 확인\)/)).toBeInTheDocument()
})

it('names its server, leads back to the servers, and starts a remediation conversation', async () => {
  const fetch = show()
  const user = userEvent.setup()
  expect(screen.getByRole('heading', { level: 1, name: 'web1 조치' })).toBeInTheDocument()
  expect(screen.getByRole('link', { name: '서버' })).toHaveAttribute('href', '#/servers')
  await user.click(await screen.findByRole('button', { name: '조치 대화 시작' }))
  expect(JSON.parse(String(posts(fetch)[0][1]?.body))).toEqual({ server: 'web1' })
  await vi.waitFor(() => expect(window.location.hash).toBe('#/c/c9'))
  window.history.replaceState(null, '', '/')
})
