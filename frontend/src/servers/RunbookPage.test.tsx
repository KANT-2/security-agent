import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { RunbookCommandView, RunbookExplanation, RunbookList, RunbookView, WorkCommandSummary } from '../api/client'
import { draftOf } from '../chat/drafts'
import { RunbookPage } from './RunbookPage'

const UPGRADE: RunbookCommandView = { position: 0, kind: 'upgrade', text: 'sudo -n apt-get update', held: null, latest: null }
const ROLLBACK: RunbookCommandView = { position: 1, kind: 'rollback', text: 'sudo apt-get install BINARY_PACKAGE=1', held: 'fill_in', latest: null }
const LIST: RunbookList = {
  vulnerabilities: [{ advisory_id: 'CVE-2026-1', records: ['DSA-1-1'], packages: ['openssl'], malicious: false, fixable: true, suppressed: false, severity: 'high', exposure: null }],
  unsettled: null,
}
const EFFECT: RunbookView['steps'][number]['effect'] = {
  change: 'patch', outcome: 'unknown', untested: 'not_run', reason: 'not simulated', installed: [], upgraded: [], removed: [], together: null,
  restart: 'services', services: [{ name: 'ssh', running: true }], reboot_pending: null,
  unknowns: [{ subject: 'sshd', reason: 'not collected', detail: 'no service fact' }],
}
const BOOK: RunbookView = {
  advisory_id: 'CVE-2026-1',
  server: 'web1',
  malicious: false,
  steps: [{ package: 'openssl', installed_version: '1', fixed_version: '2', effect: EFFECT, notes: ['Look at <b>this</b>'], commands: [UPGRADE, ROLLBACK] }],
  restart: [],
  restart_notes: [],
  response: [],
  others: [],
  not_known: [],
}
const COMMAND: WorkCommandSummary = {
  id: 7, server: 'web1', account: 'fixer', command: UPGRADE.text, reason: 'CVE-2026-1: upgrade openssl', proposed_at: '2026-12-22T01:00:00Z',
  state: 'waiting', unusual: [], long_gap: false, overdue: false, decided_by: null, decided_at: null, exit_code: null, ended_at: null, from_runbook: true,
}

function show(list: RunbookList = LIST, { book = BOOK, advisory, explanation }: { book?: RunbookView; advisory?: string; explanation?: RunbookExplanation } = {}) {
  let command = COMMAND
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    const json = (body: unknown) => new Response(JSON.stringify(body))
    if (path === '/api/servers/web1/work-account') return json({ user: 'fixer', authorized_key: null, unlocked: true })
    if (path === '/api/servers/web1/runbooks') return json(list)
    if (path === '/api/chat/work') return json({ id: 'c9' })
    if (path === '/api/servers/web1/runbook?advisory_id=CVE-2026-1') return json(book)
    if (path === '/api/servers/web1/runbook/explanation') return json(explanation)
    if (path === '/api/servers/web1/runbook/commands' && init?.method === 'POST') return json(command)
    if (path === '/api/commands/7/run') command = { ...COMMAND, state: 'finished', exit_code: 0 }
    if (path === '/api/commands/7/output') return json({ text: 'Reading lists', cut: false, most_sent: 100 })
    if (path.startsWith('/api/commands/7')) return json(command)
    throw new Error(`Unexpected request ${path}`)
  })
  vi.stubGlobal('fetch', fetch)
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RunbookPage server="web1" advisory={advisory} />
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

it('opens the vulnerability a result led to, also by its own record, before the others (#209)', async () => {
  const other = { ...LIST.vulnerabilities[0], advisory_id: 'CVE-2026-0', records: ['CVE-2026-0'] }
  show({ ...LIST, vulnerabilities: [other, ...LIST.vulnerabilities] }, { advisory: 'DSA-1-1' })
  expect(await screen.findByText(UPGRADE.text)).toBeVisible()
  const [first, second] = screen.getAllByText(/^CVE-2026-/)
  expect(first).toHaveTextContent('CVE-2026-1')
  expect(first.closest('details')).toHaveAttribute('open')
  expect(second.closest('details')).not.toHaveAttribute('open')
})

it('says when a result led to one that is not listed any more', async () => {
  show(LIST, { advisory: 'CVE-2000-1' })
  expect(await screen.findByText(/목록에 없는 번호입니다: CVE-2000-1/)).toBeInTheDocument()
})

it('tells what a fix touches, and what is not known with its reason (CHK-04)', async () => {
  show(LIST, { advisory: 'CVE-2026-1' })
  const effects = await screen.findByLabelText('파급효과')
  expect(effects).toHaveTextContent('배포판의 수정 번호만 바뀝니다.')
  expect(effects).toHaveTextContent(/확인 불가: 업그레이드를 시험하지 않았습니다/)
  expect(effects).toHaveTextContent(/ssh 실행 중, 다시 시작해야 함/)
  expect(effects).toHaveTextContent('sshd 확인 불가: 수집하지 않음 (no service fact)')
  expect(effects).not.toHaveTextContent('함께 바뀌는 패키지가 없습니다.')
})

it('names what a tested upgrade changes along with it, and that only a new system was tested', async () => {
  const effect = { ...EFFECT, outcome: 'passed' as const, untested: null, reason: '', removed: ['old-lib'], upgraded: ['libssl3', 'curl'] }
  show(LIST, { advisory: 'CVE-2026-1', book: { ...BOOK, steps: [{ ...BOOK.steps[0], effect }] } })
  const effects = await screen.findByLabelText('파급효과')
  expect(effects).toHaveTextContent('지워짐 1개: old-lib')
  expect(effects).toHaveTextContent('업그레이드됨 2개: libssl3, curl')
  expect(effects).toHaveTextContent(/새로 설치한 시스템에서 시험한 결과라/)
  expect(effects).not.toHaveTextContent('이 서버에 깔린 다른 패키지')
})

it('tells whether the fix can be had with the other packages of the server (#209)', async () => {
  const told = async (together: RunbookView['steps'][number]['effect']['together']) => {
    const book = { ...BOOK, steps: [{ ...BOOK.steps[0], effect: { ...EFFECT, together } }] }
    show(LIST, { advisory: 'CVE-2026-1', book })
    const text = (await screen.findByLabelText('파급효과')).textContent
    cleanup()
    return text
  }
  const failed = await told({ outcome: 'failed', untested: null, reason: 'E: held broken packages', removed: ['old-app'], left_out: 2 })
  expect(failed).toContain('함께 설치하지 못했습니다. E: held broken packages')
  expect(failed).toContain('지워짐 1개: old-app')
  expect(failed).toContain('2개는 시험에 쓴 저장소에 없어서')
  const unknown = await told({ outcome: 'unknown', untested: null, reason: 'scan again', removed: [], left_out: 0 })
  expect(unknown).toContain('확인 불가: scan again')
  expect(unknown).not.toContain('함께 설치할 수 있습니다')
})

it('lists the other servers that have it, and those nobody knows of (CHK-04)', async () => {
  const others = [{ server: 'web2', packages: ['openssl 1'], fixable: true, suppressed: true }]
  const not_known = [{ subject: 'db1', reason: 'not collected' as const, detail: '' }]
  show(LIST, { advisory: 'CVE-2026-1', book: { ...BOOK, others, not_known } })
  const link = await screen.findByRole('link', { name: 'web2' })
  expect(link).toHaveAttribute('href', '#/fix/web2/CVE-2026-1')
  expect(link.closest('li')).toHaveTextContent('무시됨')
  expect(screen.getByText('db1: 수집하지 않음')).toBeInTheDocument()
})

it('asks a model to explain only when told to, and never reads its text as HTML (SEC-06)', async () => {
  const explanation = { text: 'Restart it. <img src="https://evil.example/x">', note: '', why: null }
  const fetch = show(LIST, { advisory: 'CVE-2026-1', explanation })
  const button = await screen.findByRole('button', { name: '설명 붙이기' })
  expect(posts(fetch)).toEqual([])
  await userEvent.click(button)
  expect(await screen.findByText(/<img src=/)).toBeInTheDocument()
  expect(screen.getByText(/AI는 실수할 수 있습니다/)).toBeInTheDocument()
  expect(document.querySelector('img')).toBeNull()
  expect(JSON.parse(String(posts(fetch)[0][1]?.body))).toEqual({ advisory_id: 'CVE-2026-1' })
})

it('says why there is no explanation, and lets it be asked for again (MDL-04)', async () => {
  show(LIST, { advisory: 'CVE-2026-1', explanation: { text: '', note: 'no model is set', why: 'no_model' } })
  await userEvent.click(await screen.findByRole('button', { name: '설명 붙이기' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('작업 모델(VULN_AGENT_TASK_MODEL)이 설정되어 있지 않습니다.')
  expect(screen.getByRole('button', { name: '설명 붙이기' })).toBeEnabled()
})

it('starts the conversation with a message about the open vulnerability, not sent yet (REM-01)', async () => {
  show(LIST, { advisory: 'CVE-2026-1' })
  await userEvent.click(await screen.findByRole('button', { name: '조치 대화 시작' }))
  await vi.waitFor(() => expect(draftOf('c9')).toBe('CVE-2026-1 조치를 시작해 주세요.'))
})
