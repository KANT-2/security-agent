import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { PackageFix, RunbookCommandView, RunbookExplanation, RunbookView, ServerFixes, ServerReport, WorkCommandSummary } from '../api/client'
import { askConfirm } from '../common/askConfirm'
import { draftOf } from '../chat/drafts'
import { ServerPage } from './ServerPage'

vi.mock('../common/askConfirm', () => ({ askConfirm: vi.fn(async () => true) }))

const UPGRADE: RunbookCommandView = { position: 0, kind: 'upgrade', text: 'sudo -n apt-get update', held: null, latest: null }
const ROLLBACK: RunbookCommandView = { position: 1, kind: 'rollback', text: 'sudo apt-get install BINARY_PACKAGE=1', held: 'fill_in', latest: null }
const FIX: PackageFix = {
  ecosystem: 'Debian:12', package: 'openssl', version: '1', location: null, kernel: false, malicious: false, severity: 'high', exposure: null,
  fixable: 1, fixed_version: '2', restart: 'unknown', runbook: 'CVE-2026-1', advisories: ['CVE-2026-1'], records: ['DSA-1-1'],
}
const LIST: ServerFixes = { packages: [FIX], unsettled: null }
const REPORT: ServerReport = {
  server: 'web1', findings: [], check_results: [], unknowns: [], collected_at: null, not_covered: [], nvd_checked: [], only_checks: false, suppressed: [],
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

function show(list: ServerFixes = LIST, { book = BOOK, advisory, explanation, report = REPORT }: { report?: ServerReport | null; book?: RunbookView; advisory?: string; explanation?: RunbookExplanation } = {}) {
  let command = COMMAND
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    const json = (body: unknown) => new Response(JSON.stringify(body))
    if (path === '/api/servers/web1/work-account') return json({ user: 'fixer', authorized_key: null, unlocked: true })
    if (path === '/api/servers') return json([{ name: 'web1', user: 'scan', address: '192.0.2.10', port: 22 }])
    if (path === '/api/servers/web1/scan') return json(null)
    if (path.startsWith('/api/vulnerabilities?')) return json([])
    if (path === '/api/servers/web1/fixes') return json(list)
    if (path === '/api/servers/web1/results') return json({ judged_at: report && '2026-12-22T01:00:00Z', report })
    if (path === '/api/suppressions/together') return json({ count: 2, expires_at: '2027-01-21T01:00:00Z' })
    if (path === '/api/chat/work') return json({ id: 'c9' })
    if (path.startsWith('/api/servers/web1/runbook?advisory_id=')) return json(book)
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
      <ServerPage server="web1" tab="results" advisory={advisory} />
    </QueryClientProvider>,
  )
  return fetch
}

const posts = (fetch: ReturnType<typeof show>) => fetch.mock.calls.filter(([, init]) => init?.method === 'POST')

afterEach(() => vi.unstubAllGlobals())

it('prepares a command, and runs it only after the approval, with nothing to send to a model (REM-01)', async () => {
  const fetch = show()
  const user = userEvent.setup()
  await user.click(await screen.findByRole('button', { name: 'openssl 고치기' }))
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
  await userEvent.click(await screen.findByRole('button', { name: 'openssl 고치기' }))
  expect(await screen.findByText(ROLLBACK.text)).toBeInTheDocument()
  expect(screen.getByText(/BINARY_PACKAGE를 실제 패키지 이름으로/)).toBeInTheDocument()
  expect(screen.getAllByRole('button', { name: '실행 준비' })).toHaveLength(1)
  expect(screen.getByText('Look at <b>this</b>')).toBeInTheDocument()
})

it('does not let an empty list pass for a safe server (CHK-04)', async () => {
  show({ packages: [], unsettled: 'incomplete' }, { report: null })
  expect(await screen.findByText(/아직 다 점검하지 못했습니다\(일부만 확인\)/)).toBeInTheDocument()
  expect(await screen.findByText(/안전하다는 뜻이 아닙니다/)).toBeInTheDocument()
})

it('names its server, leads back to the servers, and starts a remediation conversation', async () => {
  const fetch = show()
  const user = userEvent.setup()
  expect(screen.getByRole('heading', { level: 1, name: 'web1' })).toBeInTheDocument()
  expect(screen.getByRole('link', { name: '서버' })).toHaveAttribute('href', '#/servers')
  await user.click(await screen.findByRole('button', { name: '대화로 고치기' }))
  expect(JSON.parse(String(posts(fetch)[0][1]?.body))).toEqual({ server: 'web1' })
  await vi.waitFor(() => expect(window.location.hash).toBe('#/c/c9'))
  window.history.replaceState(null, '', '/')
})

it('opens the vulnerability a result led to, also by its own record, before the others (#209)', async () => {
  const other = { ...FIX, package: 'curl', runbook: 'CVE-2026-0', advisories: ['CVE-2026-0'], records: ['CVE-2026-0'] }
  show({ ...LIST, packages: [other, FIX] }, { advisory: 'DSA-1-1', book: BOOK })
  expect(await screen.findByRole('button', { name: 'openssl 고치기' })).toHaveAttribute('aria-expanded', 'true')
  expect(screen.getByRole('button', { name: 'curl 고치기' })).toHaveAttribute('aria-expanded', 'false')
  expect(screen.getAllByRole('listitem').map((row) => row.getAttribute('aria-label')).filter(Boolean)).toEqual(['openssl', 'curl'])
  expect(await screen.findByText(UPGRADE.text)).toBeVisible()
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
  await userEvent.click(await screen.findByRole('button', { name: '대화로 고치기' }))
  await vi.waitFor(() => expect(draftOf('c9')).toBe('CVE-2026-1 조치를 시작해 주세요.'))
})

it('hides all a package has by one decision, for a while and with a reason (AGT-04)', async () => {
  const fetch = show({ ...LIST, packages: [{ ...FIX, records: ['DSA-1-1', 'DSA-2-1'] }] })
  const user = userEvent.setup()
  await user.click(await screen.findByRole('button', { name: 'openssl 무시' }))
  expect(screen.getByRole('button', { name: '무시하기' })).toBeDisabled()
  await user.type(screen.getByLabelText('이유'), '다음 점검일에 업데이트')
  await user.selectOptions(screen.getByLabelText('기간'), '7일')
  await user.click(screen.getByRole('button', { name: '무시하기' }))
  expect(await screen.findByText(/^openssl 결과를 2027년 1월 21일.*까지 무시합니다\.$/)).toBeInTheDocument()
  const [[path, init]] = posts(fetch)
  expect(path).toBe('/api/suppressions/together')
  expect(JSON.parse(String(init?.body))).toEqual({
    kind: 'advisory', targets: ['DSA-1-1', 'DSA-2-1'], server: 'web1', reason: '다음 점검일에 업데이트', days: 7,
  })
})

it('asks once more before a malicious package is hidden', async () => {
  vi.mocked(askConfirm).mockResolvedValueOnce(false)
  const fetch = show({ ...LIST, packages: [{ ...FIX, package: 'evil', malicious: true, severity: null }] })
  const user = userEvent.setup()
  await user.click(await screen.findByRole('button', { name: 'evil 무시' }))
  await user.type(screen.getByLabelText('이유'), 'x')
  await user.click(screen.getByRole('button', { name: '무시하기' }))
  expect(askConfirm).toHaveBeenCalledWith(expect.stringContaining('악성 패키지입니다'), expect.any(String))
  expect(posts(fetch)).toEqual([])
})

it('tells what failed and what is not known apart from what to update (CHK-04)', async () => {
  const report: ServerReport = {
    ...REPORT,
    check_results: [
      { server: 'web1', check: 'telnet_open', status: 'vulnerable', detail: '', unknown: null, version: 1 },
      { server: 'web1', check: 'fine', status: 'ok', detail: '', unknown: null, version: 1 },
    ],
    unknowns: [{ subject: 'sshd settings', reason: 'root required', detail: '' }, { subject: 'curl', reason: 'timed out', detail: '' }],
  }
  show({ packages: [], unsettled: null }, { report })
  const failed = await screen.findByRole('region', { name: '규칙에 걸린 것' })
  expect(within(failed).getAllByRole('listitem')).toHaveLength(1)
  expect(within(failed).getByRole('link', { name: 'telnet_open 규칙 보기' })).toHaveAttribute('href', '#/checks/telnet_open')
  const unknown = screen.getByRole('region', { name: '확인하지 못한 것 2가지' })
  await userEvent.click(within(unknown).getByRole('button', { name: /root 필요/ }))
  expect(unknown).toHaveTextContent('sshd settings')
  expect(within(unknown).getAllByRole('link', { name: '권한 정하기' })).toHaveLength(1)
  expect(within(unknown).getByRole('link', { name: '권한 정하기' })).toHaveAttribute('href', '#/servers/web1/settings')
  expect(screen.queryByText(/지금 고칠 것이 없습니다/)).toBeNull()
  expect(screen.getByText('업데이트할 패키지가 없습니다.')).toBeInTheDocument()
})

it('narrows a long list down by severity and by a CVE number', async () => {
  const packages = Array.from({ length: 12 }, (_, n): PackageFix => ({
    ...FIX, package: `p${n}`, severity: n < 2 ? 'critical' : 'low', advisories: [`CVE-2026-${100 + n}`], records: [],
  }))
  show({ packages, unsettled: null })
  const list = () => screen.getByRole('region', { name: '고칠 것' })
  await screen.findByText('12개 중 1-10')
  await userEvent.click(screen.getByRole('button', { name: '높음 2' }))
  expect(within(list()).getAllByRole('listitem')).toHaveLength(2)
  await userEvent.click(screen.getByRole('button', { name: '전체 12' }))
  await userEvent.type(screen.getByRole('searchbox', { name: '패키지나 CVE 번호로 찾기' }), 'cve-2026-111')
  expect(within(list()).getAllByRole('listitem').map((row) => row.getAttribute('aria-label'))).toEqual(['p11'])
})

it('says when a server is not registered any more', async () => {
  show()
  cleanup()
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ServerPage server="old1" tab="settings" />
    </QueryClientProvider>,
  )
  expect(await screen.findByText(/old1 서버는 등록되어 있지 않습니다/)).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: '지금 점검' })).toBeNull()
})

it('says that nothing is left to fix as a good thing only when all was read (CHK-04)', async () => {
  const empty = { packages: [], unsettled: null }
  show(empty)
  const clear = await screen.findByText('지금 고칠 것이 없습니다.')
  expect(clear.parentElement).not.toHaveClass('empty-unknown')
  cleanup()

  show(empty, { report: { ...REPORT, unknowns: [{ subject: 'curl', reason: 'timed out', detail: '' }] } })
  const partial = await screen.findByText('지금 고칠 것이 없습니다.')
  expect(partial.parentElement).toHaveClass('empty-unknown')
  expect(partial.parentElement).toHaveTextContent('안전하다는 뜻은 아닙니다')
})
