import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { CheckSummary, ServerStanding, ServerSummary } from '../api/client'
import type { ServerState } from '../overview/serverState'
import { SERVER_PAGE, ServersPage } from './ServersPage'

const WEB1: ServerSummary = { name: 'web1', user: 'scan', address: '192.0.2.10', port: 22 }
const HOST_KEY = { algorithm: 'ssh-ed25519', fingerprint: 'SHA256:abcdef', server_file: '/etc/ssh/ssh_host_ed25519_key.pub' }
const LINE = 'restrict ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq/U0s+TnUq1Yk9zG1jWbqLzP7rB2h8kxQ4H vuln-agent'
const COMMAND = `sudo -H -u scan sh -c 'umask 077; mkdir -p ~/.ssh; echo "${LINE}" >> ~/.ssh/authorized_keys'`
const WEB2: ServerSummary = { name: 'web2', user: 'scan', address: '192.0.2.20', port: 2222, authorized_key: LINE }

const JUDGED = '2026-12-22T01:00:00Z'
const standing = (name: string, rest: Partial<ServerStanding> = {}): ServerStanding => ({
  name,
  judged_at: JUDGED,
  to_fix: 0,
  malicious: false,
  severity: null,
  unknowns: 0,
  unreachable: false,
  ...rest,
})
const STANDINGS = [standing('web1')]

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
    if (path === '/api/overview') return json({ servers: STANDINGS, packages: [], exploited_at: null })
    // No check is applied to all servers unless a test says so (SRV-04).
    if (path === '/api/checks/all-servers' && !init?.method) return json([])
    throw new Error(`Unexpected request ${init?.method ?? 'GET'} ${path}`)
  })
  vi.stubGlobal('fetch', fetch)
  return fetch
}

function calls(fetch: ReturnType<typeof serve>, method: string, path: string) {
  return fetch.mock.calls.filter(([p, init]) => p === path && init?.method === method)
}

function show(state: ServerState | null = null) {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ServersPage state={state} />
    </QueryClientProvider>,
  )
}

async function fill(user: ReturnType<typeof userEvent.setup>) {
  // The form is open while there is no server, and one click away after that.
  await screen.findByRole('heading', { level: 1 })
  await waitFor(() => expect(screen.queryByText('서버 목록을 읽고 있습니다.')).toBeNull())
  const open = screen.queryByRole('button', { name: '서버 등록' })
  if (open) await user.click(open)
  await user.type(screen.getByLabelText('이름'), 'web2')
  await user.type(screen.getByLabelText('주소'), '192.0.2.20')
  await user.clear(screen.getByLabelText('포트'))
  await user.type(screen.getByLabelText('포트'), '2222')
  await user.type(screen.getByLabelText('점검 계정'), 'scan')
}


afterEach(() => vi.unstubAllGlobals())

it('registers a server only after its fingerprint is compared, then shows the key to authorize (SRV-02, #115)', async () => {
  const servers = [WEB1]
  const fetch = serve(servers, (path, init) => {
    if (path === '/api/servers/host-key') return json(HOST_KEY)
    if (path === '/api/servers' && init?.method === 'POST') {
      servers.push(WEB2)
      return json(WEB2, 201)
    }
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
  const panel = await screen.findByRole('region', { name: '공개키' })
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
  expect(within(panel).getByText(LINE)).toBeVisible()
  expect(within(panel).getByText(COMMAND)).toBeVisible()
  expect(calls(fetch, 'POST', '/api/servers/web2/test')).toHaveLength(0)
  expect(screen.getByRole('link', { name: '접속 시험하러 가기' })).toHaveAttribute('href', '#/servers/web2/settings')
  expect(screen.getByRole('link', { name: 'web2' })).toHaveAttribute('href', '#/servers/web2')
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

  expect(await screen.findByRole('alert')).toHaveTextContent(`등록하지 못했습니다. 처리하는 동안 문제가 생겼습니다.자세히HTTP 400: ${refused}`)
  expect(screen.queryByRole('article')).toBeNull()
  expect(screen.getByLabelText('이름')).toBeEnabled()
})

const PORTS: CheckSummary = { name: 'ports', version: 2, author: 'model', activation: 'active on web1' }
const TELNET: CheckSummary = { name: 'telnet_open', version: 1, author: 'model', activation: 'active on web1' }

/** A fake server where `web2` can be registered, offering `offered` and answering activations with `activate`. */
function serveOffer(offered: CheckSummary[], activate: (path: string) => Response = () => json(PORTS)) {
  const servers = [WEB1]
  return serve(servers, (path, init) => {
    if (path === '/api/servers/host-key') return json(HOST_KEY)
    if (path === '/api/servers' && init?.method === 'POST') {
      servers.push(WEB2)
      return json(WEB2, 201)
    }
    if (path === '/api/checks/all-servers') return json(offered)
    if (path.endsWith('/activate') && init?.method === 'POST') return activate(path)
  })
}

async function register(user: ReturnType<typeof userEvent.setup>) {
  await fill(user)
  await user.click(screen.getByRole('button', { name: '호스트 키 받기' }))
  await user.click(await screen.findByRole('button', { name: '같습니다. 등록' }))
}

function activations(fetch: ReturnType<typeof serve>) {
  return fetch.mock.calls
    .filter(([path, init]) => path.endsWith('/activate') && init?.method === 'POST')
    .map(([path, init]) => [path, JSON.parse(init!.body as string) as unknown])
}

it('asks whether the checks applied to all servers apply to a server registered after them (SRV-04)', async () => {
  const fetch = serveOffer([PORTS, TELNET])
  const user = userEvent.setup()
  show()
  await register(user)

  const card = await screen.findByRole('article', { name: 'web2에 적용할 점검' })
  expect(card).toHaveTextContent('모든 서버에 적용한 점검을 web2에도 적용할까요?')
  // None reaches the new server on its own: nothing is ticked or applied yet.
  const ports = within(card).getByRole('checkbox', { name: 'ports 2버전' })
  const telnet = within(card).getByRole('checkbox', { name: 'telnet_open 1버전' })
  expect(ports).not.toBeChecked()
  expect(telnet).not.toBeChecked()
  expect(within(card).getByRole('button', { name: '고른 점검 적용' })).toBeDisabled()
  expect(activations(fetch)).toEqual([])

  await user.click(ports)
  await user.click(within(card).getByRole('button', { name: '고른 점검 적용' }))
  expect(await screen.findByRole('status')).toHaveTextContent('점검 1개를 web2에 적용했습니다.')
  expect(screen.queryByRole('article')).toBeNull()
  // The administrators' activation API, for this server only.
  expect(activations(fetch)).toEqual([['/api/checks/ports/2/activate', { server: 'web2' }]])
})

it('applies none when the administrator declines', async () => {
  const fetch = serveOffer([PORTS])
  const user = userEvent.setup()
  show()
  await register(user)

  const card = await screen.findByRole('article', { name: 'web2에 적용할 점검' })
  await user.click(within(card).getByRole('button', { name: '적용하지 않음' }))
  expect(await screen.findByRole('status')).toHaveTextContent('web2에는 모든 서버에 적용한 점검을 적용하지 않았습니다.')
  expect(activations(fetch)).toEqual([])
})

it('keeps asking about the checks not applied when one is refused', async () => {
  const fetch = serveOffer([PORTS, TELNET], (path) =>
    path.includes('telnet_open') ? json({ detail: 'No server is registered under that name' }, 400) : json(PORTS),
  )
  const user = userEvent.setup()
  show()
  await register(user)

  const card = await screen.findByRole('article', { name: 'web2에 적용할 점검' })
  await user.click(within(card).getByRole('checkbox', { name: 'ports 2버전' }))
  await user.click(within(card).getByRole('checkbox', { name: 'telnet_open 1버전' }))
  await user.click(within(card).getByRole('button', { name: '고른 점검 적용' }))

  expect(await within(card).findByRole('alert')).toHaveTextContent(
    'telnet_open 점검을 적용하지 못했습니다. 처리하는 동안 문제가 생겼습니다.자세히HTTP 400: No server is registered under that name',
  )
  // The one applied leaves the list; the other can be tried again or left.
  expect(within(card).queryByRole('checkbox', { name: 'ports 2버전' })).toBeNull()
  expect(within(card).getByRole('checkbox', { name: 'telnet_open 1버전' })).toBeChecked()
  await user.click(within(card).getByRole('button', { name: '적용하지 않음' }))
  expect(await screen.findByRole('status')).toHaveTextContent('점검 1개를 web2에 적용했습니다.')
  expect(activations(fetch).map(([path]) => path)).toEqual([
    '/api/checks/ports/2/activate',
    '/api/checks/telnet_open/1/activate',
  ])
})

it('says when the checks to ask about could not be read, and reads them again', async () => {
  let refused = true
  const servers = [WEB1]
  serve(servers, (path, init) => {
    if (path === '/api/servers/host-key') return json(HOST_KEY)
    if (path === '/api/servers' && init?.method === 'POST') {
      servers.push(WEB2)
      return json(WEB2, 201)
    }
    if (path === '/api/checks/all-servers') return refused ? json({ detail: 'Database unavailable' }, 503) : json([PORTS])
  })
  const user = userEvent.setup()
  show()
  await register(user)

  const alert = await screen.findByRole('alert')
  expect(alert).toHaveTextContent('web2에 적용할지 물을 점검 목록을 읽지 못했습니다. 처리하는 동안 문제가 생겼습니다.자세히HTTP 503: Database unavailable')
  refused = false
  await user.click(within(alert).getByRole('button', { name: '다시 시도' }))
  expect(await screen.findByRole('article', { name: 'web2에 적용할 점검' })).toBeInTheDocument()
})

const names = () => screen.getAllByRole('rowheader').map((cell) => cell.textContent)

it('tells where each server stands, never a server nobody judged as fine (CHK-04)', async () => {
  serve(['web1', 'db1', 'db2', 'mail1', 'new1'].map((name) => ({ ...WEB1, name })), (path) =>
    path === '/api/overview'
      ? json({
          servers: [
            standing('web1', { to_fix: 6, severity: 'critical', unknowns: 2 }),
            standing('db1', { to_fix: 1, severity: 'low' }),
            standing('db2'),
            standing('mail1', { judged_at: null }),
          ],
          packages: [],
          exploited_at: null,
        })
      : undefined,
  )
  show()
  expect(await screen.findByRole('row', { name: /^web1 매우 높음 6개 2개/ })).toBeInTheDocument()
  expect(screen.getByRole('row', { name: /^db2 없음 없음/ })).toBeInTheDocument()
  // One registered since the counting has no standing at all.
  for (const name of ['mail1', 'new1']) expect(screen.getByRole('row', { name: `${name} 점검한 적 없음 - -` })).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: '확인 못 함 2' }))
  expect(names()).toEqual(['mail1', 'new1'])
  await userEvent.click(screen.getByRole('button', { name: '보통까지 1' }))
  expect(names()).toEqual(['db1'])
})

it('finds a server among hundreds, a page at a time', async () => {
  serve(Array.from({ length: 45 }, (_, n) => ({ ...WEB1, name: `web-${n}` })))
  show()
  await waitFor(() => expect(names()).toHaveLength(SERVER_PAGE))
  expect(screen.getByText('45개 중 1-20')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: '다음' }))
  await userEvent.click(screen.getByRole('button', { name: '다음' }))
  expect(names()).toHaveLength(5)
  expect(screen.getByRole('button', { name: '다음' })).toBeDisabled()
  // Looking for something starts at its first page.
  await userEvent.type(screen.getByRole('searchbox', { name: '서버 이름으로 찾기' }), 'web-44')
  expect(names()).toEqual(['web-44'])
})

it('opens with the servers a link asked for', async () => {
  serve([WEB1, WEB2], (path) =>
    path === '/api/overview' ? json({ servers: [standing('web1', { unreachable: true }), standing('web2')], packages: [], exploited_at: null }) : undefined,
  )
  show('unknown')
  expect(await screen.findByText('접속 안 됨')).toBeInTheDocument()
  expect(names()).toEqual(['web1'])
})

it('still lists the servers when where they stand cannot be read', async () => {
  serve([WEB1], (path) => (path === '/api/overview' ? json({ detail: 'x' }, 503) : undefined))
  show()
  expect(await screen.findByRole('alert')).toHaveTextContent('서버의 상태를 읽지 못했습니다.')
  expect(names()).toEqual(['web1'])
})
