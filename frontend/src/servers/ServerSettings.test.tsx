import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { ConnectionTest, ServerSummary } from '../api/client'
import { ServerPage } from './ServerPage'
import { askConfirm } from '../common/askConfirm'

vi.mock('../common/askConfirm', () => ({ askConfirm: vi.fn(async () => true) }))

const WEB1: ServerSummary = { name: 'web1', user: 'scan', address: '192.0.2.10', port: 22 }
const CONNECTED: ConnectionTest = { server: 'web1', connected: true, system: 'Debian GNU/Linux 12 (bookworm)', kernel: '6.1.0-21-amd64' }
const LINE = 'restrict ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq/U0s+TnUq1Yk9zG1jWbqLzP7rB2h8kxQ4H vuln-agent'
const COMMAND = `sudo -H -u scan sh -c 'umask 077; mkdir -p ~/.ssh; echo "${LINE}" >> ~/.ssh/authorized_keys'`
const WEB2: ServerSummary = { name: 'web2', user: 'scan', address: '192.0.2.20', port: 2222, authorized_key: LINE }

const FILE = '/etc/sudoers.d/vuln-agent-read'
const RULES = '# What the check account of web1 may run as root for vuln-agent (SRV-05).\nDefaults:scan !requiretty\nscan ALL=(root) NOPASSWD: /usr/sbin/sshd -T\n'
const SUDO_RULES = { server: 'web1', file: FILE, rules: RULES }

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
    if (path.endsWith('/results')) return json({ judged_at: null, report: null })
    if (path.endsWith('/work-account')) return json({ user: null, authorized_key: null, unlocked: false })
    if (path.endsWith('/sudo-rules')) return json(SUDO_RULES)
    throw new Error(`Unexpected request ${init?.method ?? 'GET'} ${path}`)
  })
  vi.stubGlobal('fetch', fetch)
  return fetch
}

function calls(fetch: ReturnType<typeof serve>, method: string, path: string) {
  return fetch.mock.calls.filter(([p, init]) => p === path && init?.method === method)
}

function show(server = 'web1') {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ServerPage server={server} tab="settings" />
    </QueryClientProvider>,
  )
}

/** The part of the page with the public line of the key the agent made. */
const keyPanel = () => screen.findByRole('region', { name: '공개키' })

afterEach(() => {
  vi.unstubAllGlobals()
  window.history.replaceState(null, '', '/')
})

it('tells where a server is and tests the connection (SRV-01)', async () => {
  serve([WEB1], (path, init) => (path === '/api/servers/web1/test' && init?.method === 'POST' ? json(CONNECTED) : undefined))
  const user = userEvent.setup()
  show()
  const row = await screen.findByRole('region', { name: '접속' })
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

it('keeps the key of a registered server at hand, and none for a key given by path (#115)', async () => {
  serve([WEB1, WEB2])
  const user = userEvent.setup()
  show('web2')
  const panel = await keyPanel()
  expect(within(panel).getByText(LINE)).toBeVisible()
  await user.click(within(panel).getByRole('button', { name: '명령 복사' }))
  expect(await navigator.clipboard.readText()).toBe(COMMAND)
  expect(within(panel).getByRole('button', { name: '복사했습니다' })).toBeInTheDocument()
  await user.click(within(panel).getByRole('button', { name: '공개키 줄 복사' }))
  expect(await navigator.clipboard.readText()).toBe(LINE)

  // The command line registered web1 with a key of its own: it has no line to show.
  cleanup()
  show('web1')
  expect(await screen.findByRole('region', { name: '접속' })).toBeInTheDocument()
  expect(screen.queryByText('공개키')).toBeNull()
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
  await vi.waitFor(() => expect(window.location.hash).toBe('#/servers'))
  expect(calls(fetch, 'DELETE', '/api/servers/web1')).toHaveLength(1)
})

it('puts nothing but what the agent wrote in a command to paste as root (#115)', async () => {
  const odd: ServerSummary = { ...WEB2, user: "scan'; rm -rf / #" }
  const line = `${LINE.slice(0, -' vuln-agent'.length)} $(id)`
  serve([odd, { ...WEB2, name: 'web3', authorized_key: line }])
  for (const [name, shown] of [['web2', LINE], ['web3', line]]) {
    show(name)
    const panel = await keyPanel()
    expect(within(panel).getByText(shown)).toBeInTheDocument()
    expect(within(panel).queryByText(/sudo/)).toBeNull()
    expect(within(panel).queryByRole('button', { name: '명령 복사' })).toBeNull()
    cleanup()
  }
})

it('shows what comes from servers as text (SEC-06)', async () => {
  const odd: ServerSummary = { name: '<b>web1</b>', user: '<i>scan</i>', address: 'x', port: 22 }
  const system = '<img src=x onerror=alert(1)>'
  serve([odd], (path) => (path.endsWith('/test') ? json({ ...CONNECTED, system }) : undefined))
  const user = userEvent.setup()
  show(odd.name)
  const row = await screen.findByRole('region', { name: '접속' })
  await user.click(within(row).getByRole('button', { name: '접속 시험' }))
  expect(await within(row).findByRole('status')).toHaveTextContent(system)
  expect(document.querySelector('.page b, .page i, .page img')).toBeNull()
})

/** The part of the page with the rules, folded until asked for. */
const sudoPanel = async () => (await screen.findByText('sudo 규칙')).closest('details')!

it('shows the sudo rules only when asked, for the administrator to put on the server (SRV-05)', async () => {
  const fetch = serve([WEB1], (path) => (path === '/api/servers/web1/sudo-rules' ? json(SUDO_RULES) : undefined))
  const user = userEvent.setup()
  show()
  const panel = await sudoPanel()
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
  await screen.findByRole('region', { name: '접속' })
  const sshd = screen.getByRole('region', { name: '정기 점검에서 sshd 인증 기록 읽기' })
  expect(sshd).toHaveTextContent('정하지 않았습니다. 정기 점검마다 이 서버를 다시 수집합니다.')
  expect(within(sshd).queryByRole('button', { name: '이번만' })).toBeNull()

  await user.click(within(sshd).getByRole('button', { name: '계속 허용' }))
  expect(await within(sshd).findByText(/계속 허용했습니다/)).toBeInTheDocument()
  expect(within(sshd).getByRole('button', { name: '계속 허용' })).toHaveAttribute('aria-pressed', 'true')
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
  const panel = await sudoPanel()
  await user.click(within(panel).getByText('sudo 규칙'))
  expect(await within(panel).findByRole('alert')).toHaveTextContent('규칙을 받지 못했습니다. 처리하는 동안 문제가 생겼습니다.자세히HTTP 400: The user of web1 cannot be named in a sudo rule')
  const sshd = screen.getByRole('region', { name: '정기 점검에서 sshd 인증 기록 읽기' })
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
  await screen.findByRole('region', { name: '접속' })
  const containers = screen.getByRole('region', { name: '컨테이너 안의 패키지 읽기' })
  expect(containers).toHaveTextContent('정하지 않았습니다. 컨테이너는 점검하지 않은 것으로 보고합니다.')
  await user.click(within(containers).getByRole('button', { name: '계속 허용' }))
  expect(await within(containers).findByText(/계속 허용했습니다/)).toBeInTheDocument()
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
  await screen.findByRole('region', { name: '접속' })
  const libraries = screen.getByRole('region', { name: '읽지 못하는 폴더에서 라이브러리 찾기' })
  expect(libraries).toHaveTextContent('정하지 않았습니다. 읽지 못한 폴더는 확인 불가로 보고합니다.')
  await user.click(within(libraries).getByRole('button', { name: '계속 허용' }))
  expect(await within(libraries).findByText(/계속 허용했습니다/)).toBeInTheDocument()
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
  await screen.findByRole('region', { name: '접속' })
  const settings = screen.getByRole('region', { name: 'sshd 설정 읽기' })
  expect(settings).toHaveTextContent('정하지 않았습니다. sshd 설정은 확인 불가 (root 필요)로 보고합니다.')
  expect(within(settings).queryByRole('button', { name: '이번만' })).toBeNull()

  await user.click(within(settings).getByRole('button', { name: '거부' }))
  expect(await within(settings).findByText(/거부했습니다/)).toBeInTheDocument()
  expect(calls(fetch, 'POST', '/api/servers/web1/sshd-settings')).toHaveLength(1)
  expect(calls(fetch, 'POST', '/api/servers/web1/sshd-settings')[0][1]?.headers).toMatchObject({ 'X-Vuln-Agent': '1' })
  // The other decision is not touched.
  expect(calls(fetch, 'POST', '/api/servers/web1/sshd-logins')).toHaveLength(0)
})

