import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { UserSettings } from '../api/client'
import { ChatApp } from '../chat/ChatApp'
import { SettingsPage } from './SettingsPage'
import { askConfirm } from '../common/askConfirm'

vi.mock('../common/askConfirm', () => ({ askConfirm: vi.fn(async () => true) }))

const SETTINGS: UserSettings = { receive_results: true, others_receive: false, channels: [], interval_hours: 3 }

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status })
}

/** A fake server keeping the user's settings, starting from `start`. */
function serve(start: UserSettings | null) {
  let settings = start
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    if (path === '/api/settings' && !init?.method) {
      return settings ? json(settings) : json({ detail: 'There is no administrator yet' }, 404)
    }
    if (path === '/api/settings/results' && init?.method === 'POST' && settings) {
      settings = { ...settings, receive_results: JSON.parse(String(init.body)).receive }
      return json(settings)
    }
    if (path === '/api/chat/main') return json({ detail: 'There is no administrator yet' }, 404)
    if (path === '/api/models' || path === '/api/chat') return json([])
    throw new Error(`Unexpected request ${init?.method ?? 'GET'} ${path}`)
  })
  vi.stubGlobal('fetch', fetch)
  return fetch
}

function posts(fetch: ReturnType<typeof serve>) {
  return fetch.mock.calls.filter(([path, init]) => path === '/api/settings/results' && init?.method === 'POST')
}

function show() {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <SettingsPage />
    </QueryClientProvider>,
  )
}

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

it('stops results coming to the main conversation while a channel still tells them (WEB-02)', async () => {
  const fetch = serve({ ...SETTINGS, channels: ['email', 'slack'] })
  const confirm = vi.mocked(askConfirm)
  show()
  const toggle = await screen.findByRole('switch', { name: /에이전트 대화로 받기/ })
  expect(toggle).toBeChecked()
  expect(screen.getByText(/알림 채널\(email, slack\)로도 알립니다/)).toHaveTextContent('3시간마다 계속됩니다')

  await userEvent.click(toggle)

  await screen.findByRole('switch', { name: /에이전트 대화로 받기/, checked: false })
  expect(confirm).not.toHaveBeenCalled()
  const [[, init]] = posts(fetch)
  expect(JSON.parse(String(init?.body))).toEqual({ receive: false })
  // Changed through the settings API with the page's header, never by the model (AGT-04).
  expect(new Headers(init?.headers).get('X-Vuln-Agent')).toBe('1')
})

it('asks first when stopping results would stop the scheduled scan (OPS-01)', async () => {
  const fetch = serve(SETTINGS)
  const confirm = vi.mocked(askConfirm).mockResolvedValue(false)
  show()
  const toggle = await screen.findByRole('switch', { name: /에이전트 대화로 받기/ })
  expect(screen.getByText(/끄면 결과를 받는 곳이 없어 정기 점검이 멈춥니다/)).toBeInTheDocument()

  await userEvent.click(toggle)
  expect(confirm).toHaveBeenCalledWith('결과 받기를 끌까요? 알림 채널이 없고 결과를 받는 다른 사용자도 없어서, 끄면 정기 점검이 멈춥니다.', expect.any(String))
  expect(toggle).toBeChecked()
  expect(posts(fetch)).toHaveLength(0)

  confirm.mockResolvedValue(true)
  await userEvent.click(toggle)
  expect(await screen.findByText(/정기 점검이 멈춰 있습니다/)).toHaveTextContent('켜면 다시 3시간마다 돕니다')
  expect(toggle).not.toBeChecked()

  await userEvent.click(toggle)
  await screen.findByRole('switch', { name: /에이전트 대화로 받기/, checked: true })
  expect(posts(fetch)).toHaveLength(2)
})

it('does not ask while another user receives results (WEB-02)', async () => {
  const fetch = serve({ ...SETTINGS, others_receive: true })
  const confirm = vi.mocked(askConfirm)
  show()
  const toggle = await screen.findByRole('switch', { name: /에이전트 대화로 받기/ })
  expect(screen.getByText(/다른 사용자도 결과를 받으므로/)).toHaveTextContent('꺼도 정기 점검은 3시간마다 계속됩니다')
  await userEvent.click(toggle)
  await screen.findByRole('switch', { name: /에이전트 대화로 받기/, checked: false })
  expect(confirm).not.toHaveBeenCalled()
  expect(posts(fetch)).toHaveLength(1)
})

it('says that settings wait for an administrator', async () => {
  serve(null)
  show()
  expect(await screen.findByText(/관리자가 생기면 설정할 수 있습니다/)).toBeInTheDocument()
  expect(screen.queryByRole('switch')).not.toBeInTheDocument()
})

it('opens from the bottom of the sidebar', async () => {
  serve(SETTINGS)
  window.history.pushState(null, '', '/')
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ChatApp />
    </QueryClientProvider>,
  )
  const button = await screen.findByRole('button', { name: '설정' })
  await userEvent.click(button)
  expect(await screen.findByRole('heading', { name: '설정', level: 1 })).toBeInTheDocument()
  expect(window.location.hash).toBe('#/settings')
  expect(button).toHaveAttribute('aria-current', 'page')
  await screen.findByRole('switch', { name: /에이전트 대화로 받기/ })
})
