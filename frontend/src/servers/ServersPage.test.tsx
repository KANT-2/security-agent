import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { CheckSummary, ConnectionTest, ServerSummary } from '../api/client'
import { ServersPage } from './ServersPage'
import { askConfirm } from '../common/askConfirm'

vi.mock('../common/askConfirm', () => ({ askConfirm: vi.fn(async () => true) }))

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
    // No administrator has scanned a server unless a test says so (#209).
    if (path.endsWith('/scan') && !init?.method) return json(null)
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

it('removes a server after asking', async () => {
  const servers = [WEB1]
  const fetch = serve(servers, (path, init) => {
    if (path === '/api/servers/web1' && init?.method === 'DELETE') {
      servers.pop()
      return new Response(null, { status: 204 })
    }
  })
  const confirm = vi.mocked(askConfirm).mockResolvedValue(false)
  const user = userEvent.setup()
  show()
  await user.click(await screen.findByRole('button', { name: 'web1 등록 삭제' }))
  expect(confirm).toHaveBeenCalledWith('“web1” 서버의 등록을 지울까요? 이 서버에만 적용한 점검 활성화도 함께 지워집니다.', expect.any(String))
  expect(calls(fetch, 'DELETE', '/api/servers/web1')).toHaveLength(0)

  confirm.mockResolvedValue(true)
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

const FILE = '/etc/sudoers.d/vuln-agent-read'
const RULES = '# What the check account of web1 may run as root for vuln-agent (SRV-05).\nDefaults:scan !requiretty\nscan ALL=(root) NOPASSWD: /usr/sbin/sshd -T\n'
const SUDO_RULES = { server: 'web1', file: FILE, rules: RULES }

/** The panel with the sudo rules of a server. */
function sudoPanel(row: HTMLElement) {
  return within(row).getByText('sudo 규칙').closest('details')!
}

it('shows the sudo rules only when asked, for the administrator to put on the server (SRV-05)', async () => {
  const fetch = serve([WEB1], (path) => (path === '/api/servers/web1/sudo-rules' ? json(SUDO_RULES) : undefined))
  const user = userEvent.setup()
  show()
  const panel = sudoPanel(await screen.findByRole('listitem', { name: 'web1' }))
  expect(panel).not.toHaveAttribute('open')
  expect(fetch.mock.calls.filter(([path]) => path === '/api/servers/web1/sudo-rules')).toHaveLength(0)

  await user.click(within(panel).getByText('sudo 규칙'))
  const rules = await within(panel).findByText(/may run as root for vuln-agent/)
  expect(rules.textContent).toBe(RULES)
  expect(within(panel).getByText(`visudo -f ${FILE}`)).toBeInTheDocument()
  await user.click(within(panel).getByRole('button', { name: '규칙 복사' }))
  expect(await navigator.clipboard.readText()).toBe(RULES)
  await user.click(within(panel).getByRole('button', { name: '명령 복사' }))
  expect(await navigator.clipboard.readText()).toBe(`visudo -f ${FILE}`)
  // Nothing is installed: no script for the server to run.
  expect(panel).not.toHaveTextContent('#!/bin/sh')
})

it('lets scheduled scans read sshd records only with always or deny (SRV-05, CHK-06)', async () => {
  const servers: ServerSummary[] = [{ ...WEB1, sshd_logins: null }]
  const fetch = serve(servers, (path, init) => {
    if (path === '/api/servers/web1/sudo-rules') return json(SUDO_RULES)
    if (path === '/api/servers/web1/sshd-logins' && init?.method === 'POST') {
      const { decision } = JSON.parse(String(init.body))
      servers[0] = { ...servers[0], sshd_logins: decision }
      return json({ server: 'web1', fact: 'sshd logins', path: 'sshd authentication log', decision })
    }
  })
  const user = userEvent.setup()
  show()
  const row = await screen.findByRole('listitem', { name: 'web1' })
  expect(within(row).getByText('sshd 기록: 정하지 않음')).toBeInTheDocument()
  const panel = sudoPanel(row)
  await user.click(within(panel).getByText('sudo 규칙'))
  const sshd = within(panel).getByRole('region', { name: '정기 점검에서 sshd 인증 기록 읽기' })
  expect(sshd).toHaveTextContent('정하지 않았습니다. 정기 점검마다 이 서버를 다시 수집합니다.')
  expect(within(sshd).queryByRole('button', { name: '이번만' })).toBeNull()

  await user.click(within(sshd).getByRole('button', { name: '계속 허용' }))
  expect(await within(sshd).findByText(/계속 허용했습니다/)).toBeInTheDocument()
  expect(within(sshd).getByRole('button', { name: '계속 허용' })).toHaveAttribute('aria-pressed', 'true')
  expect(within(row).getByText('sshd 기록: 계속 허용')).toBeInTheDocument()
  expect(calls(fetch, 'POST', '/api/servers/web1/sshd-logins')).toHaveLength(1)
  expect(calls(fetch, 'POST', '/api/servers/web1/sshd-logins')[0][1]?.headers).toMatchObject({ 'X-Vuln-Agent': '1' })
})

it('says why a decision on sshd records was not saved', async () => {
  serve([WEB1], (path) => {
    if (path === '/api/servers/web1/sudo-rules') return json({ detail: 'The user of web1 cannot be named in a sudo rule' }, 400)
    if (path === '/api/servers/web1/sshd-logins') return json({ detail: 'Service unavailable' }, 503)
  })
  const user = userEvent.setup()
  show()
  const panel = sudoPanel(await screen.findByRole('listitem', { name: 'web1' }))
  await user.click(within(panel).getByText('sudo 규칙'))
  expect(await within(panel).findByRole('alert')).toHaveTextContent('규칙을 받지 못했습니다. 처리하는 동안 문제가 생겼습니다.자세히HTTP 400: The user of web1 cannot be named in a sudo rule')
  const sshd = within(panel).getByRole('region', { name: '정기 점검에서 sshd 인증 기록 읽기' })
  await user.click(within(sshd).getByRole('button', { name: '거부' }))
  expect(await within(sshd).findByRole('alert')).toHaveTextContent('결정을 저장하지 못했습니다. 처리하는 동안 문제가 생겼습니다.자세히HTTP 503: Service unavailable')
})

it('lets every scan read the packages of containers with one decision (CHK-07, SRV-05)', async () => {
  const servers: ServerSummary[] = [{ ...WEB1, sshd_settings: 'always', containers: null }]
  const fetch = serve(servers, (path, init) => {
    if (path === '/api/servers/web1/sudo-rules') return json(SUDO_RULES)
    if (path === '/api/servers/web1/containers' && init?.method === 'POST') {
      const { decision } = JSON.parse(String(init.body))
      servers[0] = { ...servers[0], containers: decision }
      return json({ server: 'web1', fact: 'containers', path: 'package lists of running containers', decision })
    }
  })
  const user = userEvent.setup()
  show()
  const row = await screen.findByRole('listitem', { name: 'web1' })
  const panel = sudoPanel(row)
  await user.click(within(panel).getByText('sudo 규칙'))
  const containers = within(panel).getByRole('region', { name: '컨테이너 안의 패키지 읽기' })
  expect(containers).toHaveTextContent('정하지 않았습니다. 컨테이너는 점검하지 않은 것으로 보고합니다.')
  await user.click(within(containers).getByRole('button', { name: '계속 허용' }))
  expect(await within(containers).findByText(/계속 허용했습니다/)).toBeInTheDocument()
  expect(within(row).getByText('컨테이너: 계속 허용')).toBeInTheDocument()
  expect(calls(fetch, 'POST', '/api/servers/web1/containers')).toHaveLength(1)
  expect(calls(fetch, 'POST', '/api/servers/web1/sshd-settings')).toHaveLength(0)
})

it('lets every scan look for library names as root with one decision (VUL-03, SRV-05)', async () => {
  const servers: ServerSummary[] = [{ ...WEB1, sshd_settings: 'always', libraries: null }]
  const fetch = serve(servers, (path, init) => {
    if (path === '/api/servers/web1/sudo-rules') return json(SUDO_RULES)
    if (path === '/api/servers/web1/libraries' && init?.method === 'POST') {
      const { decision } = JSON.parse(String(init.body))
      servers[0] = { ...servers[0], libraries: decision }
      return json({ server: 'web1', fact: 'library names', path: 'names', decision })
    }
  })
  const user = userEvent.setup()
  show()
  const row = await screen.findByRole('listitem', { name: 'web1' })
  const panel = sudoPanel(row)
  await user.click(within(panel).getByText('sudo 규칙'))
  const libraries = within(panel).getByRole('region', { name: '읽지 못하는 폴더에서 라이브러리 찾기' })
  expect(libraries).toHaveTextContent('정하지 않았습니다. 읽지 못한 폴더는 확인 불가로 보고합니다.')
  await user.click(within(libraries).getByRole('button', { name: '계속 허용' }))
  expect(await within(libraries).findByText(/계속 허용했습니다/)).toBeInTheDocument()
  expect(within(row).getByText('라이브러리: 계속 허용')).toBeInTheDocument()
  expect(calls(fetch, 'POST', '/api/servers/web1/libraries')).toHaveLength(1)
  expect(calls(fetch, 'POST', '/api/servers/web1/sshd-settings')).toHaveLength(0)
})

it('lets every scan read sshd settings with one decision, always or deny (CHK-01, SRV-05)', async () => {
  const servers: ServerSummary[] = [{ ...WEB1, sshd_logins: 'always', sshd_settings: null }]
  const fetch = serve(servers, (path, init) => {
    if (path === '/api/servers/web1/sudo-rules') return json(SUDO_RULES)
    if (path === '/api/servers/web1/sshd-settings' && init?.method === 'POST') {
      const { decision } = JSON.parse(String(init.body))
      servers[0] = { ...servers[0], sshd_settings: decision }
      return json({ server: 'web1', fact: 'sshd settings', path: 'sshd -T', decision })
    }
  })
  const user = userEvent.setup()
  show()
  const row = await screen.findByRole('listitem', { name: 'web1' })
  expect(within(row).getByText('sshd 기록: 계속 허용')).toBeInTheDocument()
  expect(within(row).getByText('sshd 설정: 정하지 않음')).toBeInTheDocument()
  const panel = sudoPanel(row)
  await user.click(within(panel).getByText('sudo 규칙'))
  const settings = within(panel).getByRole('region', { name: 'sshd 설정 읽기' })
  expect(settings).toHaveTextContent('정하지 않았습니다. sshd 설정은 확인 불가 (root 필요)로 보고합니다.')
  expect(within(settings).queryByRole('button', { name: '이번만' })).toBeNull()

  await user.click(within(settings).getByRole('button', { name: '거부' }))
  expect(await within(settings).findByText(/거부했습니다/)).toBeInTheDocument()
  expect(within(row).getByText('sshd 설정: 거부')).toBeInTheDocument()
  expect(calls(fetch, 'POST', '/api/servers/web1/sshd-settings')).toHaveLength(1)
  expect(calls(fetch, 'POST', '/api/servers/web1/sshd-settings')[0][1]?.headers).toMatchObject({ 'X-Vuln-Agent': '1' })
  // The other decision is not touched.
  expect(calls(fetch, 'POST', '/api/servers/web1/sshd-logins')).toHaveLength(0)
  expect(within(row).getByText('sshd 기록: 계속 허용')).toBeInTheDocument()
})

it('leads from a server to fixing it, and from the list to the form below it', async () => {
  serve([WEB1])
  const user = userEvent.setup()
  show()
  expect(await screen.findByRole('link', { name: 'web1 조치' })).toHaveAttribute('href', '#/fix/web1')
  await user.click(screen.getByRole('button', { name: '서버 등록' }))
  expect(screen.getByLabelText('이름')).toHaveFocus()
})
