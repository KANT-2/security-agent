import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { ConnectionTest, ServerSummary } from '../api/client'
import { ServersPage } from './ServersPage'

const WEB1: ServerSummary = { name: 'web1', user: 'scan', address: '192.0.2.10', port: 22 }
const HOST_KEY = { algorithm: 'ssh-ed25519', fingerprint: 'SHA256:abcdef', server_file: '/etc/ssh/ssh_host_ed25519_key.pub' }
const CONNECTED: ConnectionTest = { server: 'web1', connected: true, system: 'Debian GNU/Linux 12 (bookworm)', kernel: '6.1.0-21-amd64' }
const LINE = 'restrict ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq/U0s+TnUq1Yk9zG1jWbqLzP7rB2h8kxQ4H vuln-agent'
const COMMAND = `sudo -H -u scan sh -c 'umask 077; mkdir -p ~/.ssh; echo "${LINE}" >> ~/.ssh/authorized_keys'`
const WEB2: ServerSummary = { name: 'web2', user: 'scan', address: '192.0.2.20', port: 2222, authorized_key: LINE }

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status })
}

type Route = (path: string, init: RequestInit | undefined) => Response | undefined

/** A fake server holding `servers`, with the routes given here. */
function serve(servers: ServerSummary[], route: Route = () => undefined) {
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    const response = route(path, init)
    if (response) return response
    if (path === '/api/servers' && !init?.method) return json(servers)
    throw new Error(`Unexpected request ${init?.method ?? 'GET'} ${path}`)
  })
  vi.stubGlobal('fetch', fetch)
  return fetch
}

function calls(fetch: ReturnType<typeof serve>, method: string, path: string) {
  return fetch.mock.calls.filter(([p, init]) => p === path && init?.method === method)
}

function show() {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ServersPage />
    </QueryClientProvider>,
  )
}

async function fill(user: ReturnType<typeof userEvent.setup>) {
  await user.type(screen.getByLabelText('이름'), 'web2')
  await user.type(screen.getByLabelText('주소'), '192.0.2.20')
  await user.clear(screen.getByLabelText('포트'))
  await user.type(screen.getByLabelText('포트'), '2222')
  await user.type(screen.getByLabelText('점검 계정'), 'scan')
}

/** The panel with the public line of the key the agent made for a server. */
function keyPanel(row: HTMLElement) {
  return within(row).getByText('공개키').closest('details')!
}

afterEach(() => vi.unstubAllGlobals())

it('lists the registered servers and tests the connection of one (SRV-01)', async () => {
  serve([WEB1], (path, init) => (path === '/api/servers/web1/test' && init?.method === 'POST' ? json(CONNECTED) : undefined))
  const user = userEvent.setup()
  show()
  const row = await screen.findByRole('listitem', { name: 'web1' })
  expect(row).toHaveTextContent('scan@192.0.2.10:22')

  await user.click(within(row).getByRole('button', { name: '접속 시험' }))
  expect(await within(row).findByRole('status')).toHaveTextContent('접속했습니다. Debian GNU/Linux 12 (bookworm), 커널 6.1.0-21-amd64')
})

it('shows a failed connection as an unknown result with its reason (CHK-04)', async () => {
  const failed: ConnectionTest = {
    server: 'web1',
    connected: false,
    reason: 'host key mismatch',
    detail: 'the server presented a host key other than the registered one',
  }
  serve([WEB1], (path) => (path === '/api/servers/web1/test' ? json(failed) : undefined))
  const user = userEvent.setup()
  show()
  await user.click(await screen.findByRole('button', { name: '접속 시험' }))
  const result = await screen.findByRole('status')
  expect(result).toHaveTextContent('접속하지 못했습니다. 확인 불가 (호스트 키 불일치)')
  expect(result).toHaveTextContent('the server presented a host key other than the registered one')
  expect(result).toHaveClass('server-result-unknown')
})

it('registers a server only after its fingerprint is compared, then shows the key to authorize (SRV-02, #115)', async () => {
  const servers = [WEB1]
  const fetch = serve(servers, (path, init) => {
    if (path === '/api/servers/host-key') return json(HOST_KEY)
    if (path === '/api/servers' && init?.method === 'POST') {
      servers.push(WEB2)
      return json(WEB2, 201)
    }
    if (path === '/api/servers/web2/test') return json({ ...CONNECTED, server: 'web2' })
  })
  const user = userEvent.setup()
  show()
  // The agent makes the key: the form asks for none, not even a path.
  expect(screen.queryByLabelText(/키/)).toBeNull()
  await fill(user)
  await user.click(screen.getByRole('button', { name: '호스트 키 받기' }))

  const card = await screen.findByRole('article', { name: 'web2 호스트 키 확인' })
  expect(card).toHaveTextContent('SHA256:abcdef')
  expect(within(card).getByText('ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub')).toBeInTheDocument()
  // What was compared cannot change before it is saved.
  expect(screen.getByLabelText('이름')).toBeDisabled()
  expect(calls(fetch, 'POST', '/api/servers')).toHaveLength(0)
  const [, read] = calls(fetch, 'POST', '/api/servers/host-key')[0]
  expect(JSON.parse(read!.body as string)).toEqual({
    name: 'web2',
    address: '192.0.2.20',
    port: 2222,
    user: 'scan',
  })

  await user.click(within(card).getByRole('button', { name: '같습니다. 등록' }))
  const row = await screen.findByRole('listitem', { name: 'web2' })
  const [, saved] = calls(fetch, 'POST', '/api/servers')[0]
  expect(JSON.parse(saved!.body as string)).toEqual({
    name: 'web2',
    address: '192.0.2.20',
    port: 2222,
    user: 'scan',
    fingerprint: 'SHA256:abcdef',
  })
  expect(screen.queryByRole('article')).toBeNull()
  expect(screen.getByLabelText('이름')).toHaveValue('')

  // The key cannot log in until it is authorized, so it is shown and nothing is tested yet.
  const panel = keyPanel(row)
  expect(panel).toHaveAttribute('open')
  expect(within(panel).getByText(LINE)).toBeVisible()
  expect(within(panel).getByText(COMMAND)).toBeVisible()
  expect(calls(fetch, 'POST', '/api/servers/web2/test')).toHaveLength(0)
  expect(within(row).queryByRole('status')).toBeNull()

  await user.click(within(row).getByRole('button', { name: '접속 시험' }))
  expect(await within(row).findByRole('status')).toHaveTextContent('접속했습니다.')
})

it('keeps the key of a registered server at hand, and none for a key given by path (#115)', async () => {
  serve([WEB1, WEB2])
  const user = userEvent.setup()
  show()
  const row = await screen.findByRole('listitem', { name: 'web2' })
  const panel = keyPanel(row)
  expect(panel).not.toHaveAttribute('open')
  expect(within(panel).getByText(LINE)).not.toBeVisible()

  await user.click(within(panel).getByText('공개키'))
  expect(within(panel).getByText(LINE)).toBeVisible()
  await user.click(within(panel).getByRole('button', { name: '명령 복사' }))
  expect(await navigator.clipboard.readText()).toBe(COMMAND)
  expect(within(panel).getByRole('button', { name: '복사했습니다' })).toBeInTheDocument()
  await user.click(within(panel).getByRole('button', { name: '공개키 줄 복사' }))
  expect(await navigator.clipboard.readText()).toBe(LINE)

  // The command line registered web1 with a key of its own: it has no line to show.
  expect(within(screen.getByRole('listitem', { name: 'web1' })).queryByText('공개키')).toBeNull()
})

it('saves nothing when the fingerprint is not the server’s', async () => {
  const fetch = serve([], (path) => (path === '/api/servers/host-key' ? json(HOST_KEY) : undefined))
  const user = userEvent.setup()
  show()
  await fill(user)
  await user.click(screen.getByRole('button', { name: '호스트 키 받기' }))
  await user.click(await screen.findByRole('button', { name: '다릅니다. 취소' }))

  expect(screen.queryByRole('article')).toBeNull()
  expect(screen.getByLabelText('이름')).toBeEnabled()
  expect(screen.getByLabelText('이름')).toHaveValue('web2')
  expect(calls(fetch, 'POST', '/api/servers')).toHaveLength(0)
})

it('shows why a server could not be registered, and lets the form be changed', async () => {
  const refused = 'The server now presents a host key other than the one you compared.'
  serve([], (path, init) => {
    if (path === '/api/servers/host-key') return json(HOST_KEY)
    if (path === '/api/servers' && init?.method === 'POST') return json({ detail: refused }, 400)
  })
  const user = userEvent.setup()
  show()
  await fill(user)
  await user.click(screen.getByRole('button', { name: '호스트 키 받기' }))
  await user.click(await screen.findByRole('button', { name: '같습니다. 등록' }))

  expect(await screen.findByRole('alert')).toHaveTextContent(`등록하지 못했습니다. ${refused}`)
  expect(screen.queryByRole('article')).toBeNull()
  expect(screen.getByLabelText('이름')).toBeEnabled()
})

it('removes a server after asking', async () => {
  const servers = [WEB1]
  const fetch = serve(servers, (path, init) => {
    if (path === '/api/servers/web1' && init?.method === 'DELETE') {
      servers.pop()
      return new Response(null, { status: 204 })
    }
  })
  const confirm = vi.fn(() => false)
  vi.stubGlobal('confirm', confirm)
  const user = userEvent.setup()
  show()
  await user.click(await screen.findByRole('button', { name: 'web1 등록 삭제' }))
  expect(confirm).toHaveBeenCalledWith('“web1” 서버의 등록을 지울까요? 이 서버에만 적용한 점검 활성화도 함께 지워집니다.')
  expect(calls(fetch, 'DELETE', '/api/servers/web1')).toHaveLength(0)

  confirm.mockReturnValue(true)
  await user.click(screen.getByRole('button', { name: 'web1 등록 삭제' }))
  expect(await screen.findByText('아직 등록된 서버가 없습니다. 아래에서 등록하세요.')).toBeInTheDocument()
  expect(calls(fetch, 'DELETE', '/api/servers/web1')).toHaveLength(1)
})

it('puts nothing but what the agent wrote in a command to paste as root (#115)', async () => {
  const odd: ServerSummary = { ...WEB2, user: "scan'; rm -rf / #" }
  const line = `${LINE.slice(0, -' vuln-agent'.length)} $(id)`
  serve([odd, { ...WEB2, name: 'web3', authorized_key: line }])
  show()
  for (const [name, shown] of [['web2', LINE], ['web3', line]]) {
    const panel = keyPanel(await screen.findByRole('listitem', { name }))
    expect(within(panel).getByText(shown)).toBeInTheDocument()
    expect(within(panel).queryByText(/sudo/)).toBeNull()
    expect(within(panel).queryByRole('button', { name: '명령 복사' })).toBeNull()
  }
})

it('shows what comes from servers as text (SEC-06)', async () => {
  const odd: ServerSummary = { name: '<b>web1</b>', user: '<i>scan</i>', address: 'x', port: 22 }
  const system = '<img src=x onerror=alert(1)>'
  serve([odd], (path) => (path.endsWith('/test') ? json({ ...CONNECTED, system }) : undefined))
  const user = userEvent.setup()
  show()
  const row = await screen.findByRole('listitem', { name: '<b>web1</b>' })
  await user.click(within(row).getByRole('button', { name: '접속 시험' }))
  expect(await within(row).findByRole('status')).toHaveTextContent(system)
  expect(document.querySelector('.page b, .page i, .page img')).toBeNull()
})
