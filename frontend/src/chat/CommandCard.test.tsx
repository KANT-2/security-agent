import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { WorkCommandSummary } from '../api/client'
import type { CommandRequest } from '../api/events'
import { CommandCard } from './CommandCard'

const REQUEST: CommandRequest = { id: 'c1', type: 'command', command: 7, server: 'web1' }
const COMMAND: WorkCommandSummary = {
  id: 7,
  server: 'web1',
  account: 'fixer',
  command: 'sudo -n apt-get install -y openssl\nsudo -n systemctl restart nginx',
  reason: 'Upgrades openssl',
  proposed_at: '2026-12-22T01:00:00Z',
  state: 'waiting',
  unusual: [],
  long_gap: false,
  overdue: false,
  decided_by: null,
  decided_at: null,
  exit_code: null,
  ended_at: null, from_runbook: false,
}

/** A server with one command. `after` is what it answers to running or denying it, then to reading it again. */
function show(command: WorkCommandSummary, { unlocked = true, after = [] as (WorkCommandSummary | Response)[], canDecide = true, output = '', most = 100, settled = false } = {}) {
  let now = command
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    if (path === '/api/servers/web1/work-account') {
      return new Response(JSON.stringify({ user: 'fixer', authorized_key: null, unlocked }))
    }
    if (path === '/api/commands/7/output') return new Response(JSON.stringify({ text: output, cut: false, most_sent: most }))
    if (path === '/api/commands/7/send') return new Response(null, { status: 204 })
    if (init?.method === 'POST' || now.state === 'running') {
      const next = after.shift()
      if (next instanceof Response) return next
      if (next) now = next
    }
    return new Response(JSON.stringify(now))
  })
  vi.stubGlobal('fetch', fetch)
  const onSettled = vi.fn()
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <CommandCard request={REQUEST} settled={settled} canDecide={canDecide} onSettled={onSettled} />
    </QueryClientProvider>,
  )
  return { fetch, onSettled }
}

const posts = (fetch: ReturnType<typeof show>['fetch']) =>
  fetch.mock.calls.filter(([, init]) => init?.method === 'POST').map(([path]) => path)

afterEach(() => vi.unstubAllGlobals())

it('shows the server, the account and the whole command, and nothing runs before the button (REM-01)', async () => {
  const { fetch, onSettled } = show(COMMAND)
  const text = await screen.findByLabelText('명령 전체')
  expect(text.textContent).toBe(COMMAND.command)
  expect(screen.getByRole('heading', { level: 3 })).toHaveTextContent('web1에서 이 명령을 실행할까요?')
  expect(screen.getByText('fixer')).toBeInTheDocument()
  expect(screen.getByText('모델이 쓴 이유:').parentElement).toHaveTextContent('Upgrades openssl')
  // One command at a time: no way to allow more than this one.
  expect(screen.getAllByRole('button').map((button) => button.textContent)).toEqual(['실행', '거부'])
  expect(posts(fetch)).toEqual([])
  expect(onSettled).not.toHaveBeenCalled()
})

it('runs it once, follows it to its end, and then lets the conversation go on', async () => {
  const running: WorkCommandSummary = { ...COMMAND, state: 'running' }
  const { fetch, onSettled } = show(COMMAND, { after: [running, { ...running, state: 'finished', exit_code: 3 }] })
  await screen.findByText('이 명령 그대로 한 번만 실행합니다. 명령은 기록에 남습니다.')
  await userEvent.click(screen.getByRole('button', { name: '실행' }))
  expect(await screen.findByText('실행하고 있습니다.')).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: '실행' })).toBeNull()
  expect(onSettled).not.toHaveBeenCalled()
  expect(await screen.findByText('실패했습니다. 종료 코드 3', {}, { timeout: 3000 })).toBeInTheDocument()
  // It printed nothing, so there is nothing to choose.
  await waitFor(() => expect(onSettled).toHaveBeenCalledTimes(1))
  expect(posts(fetch)).toEqual(['/api/commands/7/run'])
})

const FINISHED: WorkCommandSummary = { ...COMMAND, state: 'finished', exit_code: 0 }

it('shows what a command printed, and sends only what is left of it once the button is pressed (SEC-04)', async () => {
  const { fetch, onSettled } = show(COMMAND, { after: [FINISHED], output: 'token=abc\n<b>2</b> upgraded' })
  await screen.findByText(/한 번만 실행합니다/)
  await userEvent.click(screen.getByRole('button', { name: '실행' }))
  const box = await screen.findByLabelText('모델에 보낼 출력')
  expect(box).toHaveValue('token=abc\n<b>2</b> upgraded')
  expect(screen.getByRole('heading', { level: 3 })).toHaveTextContent('web1에서 실행한 명령')
  // It waits for the administrator: nothing is sent, and the conversation does not go on.
  expect(posts(fetch)).toEqual(['/api/commands/7/run'])
  expect(onSettled).not.toHaveBeenCalled()
  await userEvent.clear(box)
  expect(screen.getByRole('button', { name: '보내기' })).toBeDisabled()
  await userEvent.type(box, '2 upgraded')
  await userEvent.click(screen.getByRole('button', { name: '보내기' }))
  await waitFor(() => expect(onSettled).toHaveBeenCalledTimes(1))
  const [, init] = fetch.mock.calls.find(([path]) => path === '/api/commands/7/send')!
  expect(JSON.parse(String(init?.body))).toEqual({ text: '2 upgraded' })
})

it('goes on without sending when the administrator says so', async () => {
  const { fetch, onSettled } = show(FINISHED, { output: 'token=abc' })
  await userEvent.click(await screen.findByRole('button', { name: '보내지 않고 계속' }))
  expect(onSettled).toHaveBeenCalledTimes(1)
  expect(posts(fetch)).toEqual([])
})

it('offers the end of a long output, and no more than can be sent', async () => {
  show(FINISHED, { output: 'first line\nsecond line\nlast', most: 20 })
  const box = await screen.findByLabelText('모델에 보낼 출력')
  expect(box).toHaveValue('second line\nlast')
  expect(screen.getByLabelText('명령의 출력').textContent).toBe('first line\nsecond line\nlast')
  await userEvent.type(box, ' and more')
  expect(screen.getByRole('alert')).toHaveTextContent('한 번에 20자까지')
  expect(screen.getByRole('button', { name: '보내기' })).toBeDisabled()
})

it('keeps the output to read, but not to send, once the conversation went on', async () => {
  const { fetch } = show(FINISHED, { output: 'done', settled: true })
  await userEvent.click(await screen.findByText('출력 보기'))
  expect((await screen.findByLabelText('명령의 출력')).textContent).toBe('done')
  expect(screen.queryByRole('button')).toBeNull()
  expect(posts(fetch)).toEqual([])
})

it('goes on at once when the command is denied', async () => {
  const { fetch, onSettled } = show(COMMAND, { after: [{ ...COMMAND, state: 'denied' }] })
  await userEvent.click(await screen.findByRole('button', { name: '거부' }))
  expect(await screen.findByText('거부했습니다. 실행하지 않았습니다.')).toBeInTheDocument()
  expect(onSettled).toHaveBeenCalledTimes(1)
  expect(posts(fetch)).toEqual(['/api/commands/7/deny'])
})

it('cannot be run while the key is locked, and says what to do', async () => {
  show(COMMAND, { unlocked: false })
  expect(await screen.findByText(/작업 계정의 키를 먼저 여세요/)).toBeInTheDocument()
  expect(screen.getByRole('button', { name: '실행' })).toBeDisabled()
  expect(screen.getByRole('button', { name: '거부' })).toBeEnabled()
})

it('points out characters that may be others, and text after a long gap', async () => {
  show({ ...COMMAND, unusual: ['е (U+0435 CYRILLIC SMALL LETTER IE)'], long_gap: true })
  expect(await screen.findByText(/U\+0435/)).toBeInTheDocument()
  expect(screen.getByText(/긴 빈칸 뒤에 명령이 이어집니다/)).toBeInTheDocument()
})

it('keeps the choice when the server cannot be reached', async () => {
  const refused = new Response(JSON.stringify({ detail: 'web1: connection failed', reason: 'connection failed' }), { status: 502 })
  const { onSettled } = show(COMMAND, { after: [refused] })
  await screen.findByText(/한 번만 실행합니다/)
  await userEvent.click(screen.getByRole('button', { name: '실행' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('처리하지 못했습니다.')
  expect(screen.getByRole('button', { name: '실행' })).toBeEnabled()
  expect(onSettled).not.toHaveBeenCalled()
})

it('starts nothing by itself for a command that was over when the conversation was opened', async () => {
  const { onSettled } = show({ ...COMMAND, state: 'unknown' })
  expect(await screen.findByText(/^결과 모름/)).toBeInTheDocument()
  expect(onSettled).not.toHaveBeenCalled()
})

it('shows what the model wrote as text (SEC-06)', async () => {
  show({ ...COMMAND, command: 'echo "<b>x</b>"', reason: '**bold** <img src=x>' })
  expect((await screen.findByLabelText('명령 전체')).textContent).toBe('echo "<b>x</b>"')
  expect(screen.getByText(/\*\*bold\*\* <img src=x>/)).toBeInTheDocument()
  expect(document.querySelector('article b, article img')).toBeNull()
})

it('says how to allow sudo when it refused the work account, and nothing of it otherwise (REM-01)', async () => {
  const failed: WorkCommandSummary = { ...COMMAND, state: 'finished', exit_code: 1 }
  show(failed, { output: 'sudo: a password is required' })
  expect(await screen.findByText(/작업 계정 fixer에 비밀번호 없는 sudo 권한이 없어/)).toBeInTheDocument()
  expect(screen.getByText(/^sudo sh -c .*visudo -cf/)).toBeInTheDocument()
})

it('does not blame sudo for another failure', async () => {
  show({ ...COMMAND, state: 'finished', exit_code: 100 }, { output: 'E: Unable to locate package openssl' })
  expect(await screen.findByLabelText('모델에 보낼 출력')).toBeInTheDocument()
  expect(screen.queryByText(/sudo 권한이 없어/)).toBeNull()
})
