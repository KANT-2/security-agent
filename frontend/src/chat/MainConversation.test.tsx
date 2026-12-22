import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { ChatApp } from './ChatApp'

const ACTIVITY = {
  servers: 2,
  interval_hours: 3,
  running: false,
  next_at: '2026-12-19T15:00:00Z',
  last_started_at: '2026-12-19T12:00:00Z',
  last_ended_at: '2026-12-19T12:05:00Z',
  last_failure: '',
  receiving: true,
  paused: false,
}
const MAIN = { thread_id: 'main1', latest_result_id: 7, activity: ACTIVITY }
const FOUND = {
  role: 'result',
  parts: [],
  result_id: 7,
  posted_at: '2026-12-19T12:05:00Z',
  result: {
    reports: [
      {
        server: 'web1',
        findings: [
          {
            server: 'web1',
            advisory_id: 'CVE-2024-6387',
            ecosystem: 'Debian:12',
            package: 'openssh-server',
            version: '1:9.2p1-2',
            fix: 'available',
            fixed_version: '1:9.2p1-2+deb12u3',
            location: null,
            malicious: false,
          },
        ],
        check_results: [],
        unknowns: [{ subject: 'Debian packages', reason: 'permission denied', detail: '' }],
        collected_at: null,
        not_covered: [],
        nvd_checked: [],
        only_checks: false,
        suppressed: [],
      },
    ],
    failure: '',
    summary: 'Upgrade **openssh** first. <img src="https://example.com/x.png">',
    note: '',
  },
}
const FAILED = {
  role: 'result',
  parts: [],
  result_id: 8,
  posted_at: '2026-12-19T15:00:00Z',
  result: { reports: [], failure: 'OSError', summary: '', note: '' },
}

/** Stands in for the browser's EventSource: the test sends the server's events. */
class Source {
  static all: Source[] = []
  url: string
  closed = false
  listeners: Record<string, ((event: MessageEvent<string>) => void)[]> = {}
  constructor(url: string) {
    this.url = url
    Source.all.push(this)
  }
  addEventListener(type: string, listener: (event: MessageEvent<string>) => void) {
    ;(this.listeners[type] ??= []).push(listener)
  }
  close() {
    this.closed = true
  }
  send(type: string, data: object) {
    act(() => this.listeners[type]?.forEach((listener) => listener(new MessageEvent(type, { data: JSON.stringify(data) }))))
  }
}

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status })
}

/** A fake server with the given main conversation and the entries of its transcript. */
function serve(main: object | null, entries: () => object[]) {
  const fetch = vi.fn(async (path: string) => {
    if (path === '/api/chat/main') return main ? json(main) : json({ detail: 'There is no administrator yet' }, 404)
    if (path === '/api/chat/main1') return json({ thread_id: 'main1', title: '', entries: entries(), requests: [] })
    if (path === '/api/models') return json([])
    if (path === '/api/chat') return json([])
    throw new Error(`Unexpected request ${path}`)
  })
  vi.stubGlobal('fetch', fetch)
  return fetch
}

function show() {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ChatApp />
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  Source.all = []
  vi.stubGlobal('EventSource', Source)
  localStorage.clear()
  window.history.pushState(null, '', '/')
})

afterEach(() => {
  vi.unstubAllGlobals()
})

it('keeps the main conversation at the top of the list, marked while it has unseen results', async () => {
  serve(MAIN, () => [FOUND])
  show()
  const main = await screen.findByRole('button', { name: /에이전트/ })
  expect(within(main).getByRole('status', { name: '새 결과가 있습니다' })).toBeInTheDocument()

  await userEvent.click(main)

  expect(await screen.findByRole('heading', { name: '에이전트' })).toBeInTheDocument()
  await screen.findByRole('article', { name: '점검 결과 알림' })
  expect(screen.queryByRole('status', { name: '새 결과가 있습니다' })).not.toBeInTheDocument()
  expect(localStorage.getItem('vuln-agent.main-seen')).toBe('7')
})

it('shows the verdicts code made apart from the summary the model wrote', async () => {
  // AGT-03: the verdicts come from code; the summary is marked as the model's, without HTML.
  serve(MAIN, () => [FOUND])
  window.history.pushState(null, '', '#/c/main1')
  show()
  const card = await screen.findByRole('article', { name: '점검 결과 알림' })
  expect(within(card).getByText('아래 판정은 모델 없이 코드가 만들었습니다.')).toBeInTheDocument()
  expect(within(card).getByText('web1')).toBeInTheDocument()
  expect(within(card).getByText('취약')).toBeInTheDocument()
  expect(card).toHaveTextContent('CVE-2024-6387 · 1:9.2p1-2+deb12u3에서 고쳐짐')
  expect(card).toHaveTextContent('Debian packages: 권한 부족')

  const summary = within(card).getByRole('region', { name: '모델 요약' })
  expect(within(summary).getByText('openssh').tagName).toBe('STRONG')
  expect(summary).toHaveTextContent('AI는 실수할 수 있으니')
  expect(card.querySelector('img')).toBeNull()
  expect(within(card).getByText('Upgrade', { exact: false }).closest('section')).toBe(summary)
})

it('shows what the scheduled scan does above the main conversation', async () => {
  serve(MAIN, () => [FOUND])
  window.history.pushState(null, '', '#/c/main1')
  show()
  const line = await screen.findByLabelText('정기 점검 상태')
  expect(line).toHaveTextContent('3시간마다 정기 점검')
  expect(line).toHaveTextContent('서버 2대')
  expect(line).toHaveTextContent('다음')
  expect(line).toHaveTextContent('마지막 점검')
})

it('says when results do not come here, and when scans wait for nobody to hear them', async () => {
  // OPS-01: a channel still tells the results; without one the scan waits.
  serve({ ...MAIN, activity: { ...ACTIVITY, receiving: false } }, () => [FOUND])
  window.history.pushState(null, '', '#/c/main1')
  show()
  const line = await screen.findByLabelText('정기 점검 상태')
  expect(line).toHaveTextContent('3시간마다 정기 점검')
  expect(line).toHaveTextContent('이 대화로 결과를 받지 않음')

  Source.all[0].send('main', { ...MAIN, activity: { ...ACTIVITY, receiving: false, paused: true, next_at: null } })
  await waitFor(() => expect(line).toHaveTextContent('정기 점검 멈춤: 결과를 받는 곳이 없습니다'))
  expect(line).not.toHaveTextContent('3시간마다')
  expect(line).not.toHaveTextContent('다음')
  expect(line).not.toHaveTextContent('이 대화로 결과를 받지 않음')
})

it('adds a result posted while the page is open without reloading', async () => {
  // WEB-02: the server tells the open page, and only the new result is added.
  let entries = [FOUND]
  const fetch = serve(MAIN, () => entries)
  window.history.pushState(null, '', '#/c/main1')
  show()
  await screen.findByRole('article', { name: '점검 결과 알림' })
  await waitFor(() => expect(Source.all).toHaveLength(1))
  const [source] = Source.all
  expect(source.url).toBe('/api/chat/main/events')

  entries = [FOUND, FAILED]
  source.send('main', { ...MAIN, latest_result_id: 8 })

  expect(await screen.findByText('정기 점검을 끝내지 못했습니다')).toBeInTheDocument()
  expect(screen.getByText(/오류가 났습니다 \(OSError\)/)).toBeInTheDocument()
  expect(screen.getAllByRole('article', { name: '점검 결과 알림' })).toHaveLength(2)
  expect(fetch.mock.calls.filter(([path]) => path === '/api/chat/main1').length).toBeGreaterThanOrEqual(2)
})

it('says why a result has no summary', async () => {
  const plain = { ...FOUND, result: { ...FOUND.result, summary: '', note: 'the model refused' } }
  serve(MAIN, () => [plain])
  window.history.pushState(null, '', '#/c/main1')
  show()
  expect(await screen.findByText('모델 요약 없음: the model refused')).toBeInTheDocument()
  expect(screen.queryByRole('region', { name: '모델 요약' })).not.toBeInTheDocument()
})

it('shows the classification of new vulnerabilities as text, exactly as code wrote it', async () => {
  // AGT-05: no Markdown or HTML, as the IDs and package names come from outside (SEC-06).
  const text = 'Check needed (1):\n- GHSA-<b>1</b>: web1 (npm **evil** 1.0)\n<img src="https://example.com/x.png">'
  const classified = {
    ...FOUND,
    result_id: 9,
    result: { reports: [], failure: '', summary: '', note: '', classification: text },
  }
  serve(MAIN, () => [classified])
  window.history.pushState(null, '', '#/c/main1')
  show()
  const card = await screen.findByRole('article', { name: '새 취약점 분류 결과' })
  expect(within(card).getByRole('heading', { name: '새 취약점 분류' })).toBeInTheDocument()
  expect(card.querySelector('pre')?.textContent).toBe(text)
  expect(card.querySelector('img, b, strong')).toBeNull()
  expect(within(card).queryByText(/모델 요약/)).not.toBeInTheDocument()
})

it('has no main conversation until there is a user for the page', async () => {
  const fetch = serve(null, () => [])
  show()
  await waitFor(() => expect(fetch).toHaveBeenCalledWith('/api/chat/main'))
  expect(screen.queryByRole('button', { name: /에이전트/ })).not.toBeInTheDocument()
  expect(Source.all).toHaveLength(0)
})
