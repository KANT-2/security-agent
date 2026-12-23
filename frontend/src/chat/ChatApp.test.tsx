import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import type { ServerReport } from '../api/client'
import { ChatApp } from './ChatApp'
import { askConfirm } from '../common/askConfirm'

vi.mock('../common/askConfirm', () => ({ askConfirm: vi.fn(async () => true) }))

const ACTIVATION = { id: 'a1', type: 'activation', check: 'ports', version: 2, source: 'port 23 or 2323 is open' }
const END: [string, object] = ['end', { reports: [], stop_reason: '' }]
const QUESTION = {
  id: 'q1',
  type: 'question',
  question: 'Which servers?',
  multi_select: true,
  options: [{ label: 'web1', description: 'Just judged' }, { label: 'db1' }],
}
const DETAIL = {
  name: 'ports',
  version: 2,
  author: 'model',
  activation: 'draft',
  source: ACTIVATION.source,
  replaces: { version: 1, source: 'port 23 is open', advisories: [], servers: ['db1'] },
  advisories: [],
  unusual_characters: [],
  examples: [{ expected: 'vulnerable', facts: { 'port.23.open': true }, packages: [] }],
}
const MODELS = [
  {
    id: 'anthropic:claude-opus-5-5',
    name: 'Claude Opus 5.5',
    provider: 'anthropic',
    available: true,
    provider_label: 'Anthropic',
    destination: 'Anthropic',
    efforts: ['low', 'medium', 'high', 'xhigh', 'max'],
    default_effort: 'medium',
  },
  {
    id: 'openai:gpt-6.2-sol',
    name: 'GPT-6.2 Sol',
    provider: 'openai',
    available: true,
    provider_label: 'OpenAI',
    destination: 'OpenAI',
    efforts: ['low', 'medium', 'high', 'xhigh', 'max'],
    default_effort: null,
  },
  {
    id: 'google_genai:gemini-4-carbon',
    name: 'Gemini 4 Carbon',
    provider: 'google_genai',
    available: true,
    provider_label: 'Google',
    destination: 'Google',
    efforts: ['low', 'medium', 'high'],
    default_effort: 'medium',
  },
  {
    id: 'openai_compatible:qwen3:8b',
    name: 'qwen3:8b',
    provider: 'openai_compatible',
    available: true,
    provider_label: 'OpenAI-compatible server',
    destination: 'llm.internal:8000',
    efforts: [],
    default_effort: null,
  },
]

function sse(...events: [string, object][]) {
  const body = events.map(([event, data]) => `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`)
  return new Response(body.join(''), { headers: { 'Content-Type': 'text/event-stream' } })
}

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status })
}

/** What an administrator saw of a check on a server (SRV-04). */
const trial = (server: string, status = 'vulnerable') => ({
  result: { server, check: 'ports', status, detail: '', unknown: null, version: 2 },
  applies: true,
  collected_at: '2026-12-21T05:06:00Z',
  tried_at: '2026-12-21T06:00:00Z',
})

type Route = (path: string, init?: RequestInit) => Response | undefined

/** A fake server: the routes given here, plus the lists every page reads. */
function serve(route: Route, { models = MODELS, conversations = [] as object[] } = {}) {
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    const response = route(path, init)
    if (response) return response
    if (path === '/api/models') return json(models)
    if (path === '/api/overview') return json({ servers: [], packages: [], exploited_at: null })
    if (path === '/api/servers') return json([{ name: 'web1', user: 'scan', address: 'x', port: 22 }])
    if (path.endsWith('/trials')) return json({ needed: false, trials: [trial('web1')] })
    if (path === '/api/chat' && init?.method === 'POST') return json({ id: 'new' })
    if (path === '/api/chat') return json(conversations)
    throw new Error(`Unexpected request ${init?.method ?? 'GET'} ${path}`)
  })
  vi.stubGlobal('fetch', fetch)
  return fetch
}

function sent(fetch: ReturnType<typeof serve>, ending: string) {
  const [, init] = fetch.mock.calls.find(([path]) => path.endsWith(ending))!
  return { body: JSON.parse(init!.body as string), headers: init!.headers }
}

function show() {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ChatApp />
    </QueryClientProvider>,
  )
}

/** Open the page, pick Claude Opus 5.5 and send the first message. */
async function start(message = 'Go') {
  const user = userEvent.setup()
  show()
  await user.click(screen.getByRole('button', { name: '모델 선택' }))
  await user.click(await screen.findByRole('menuitemradio', { name: /Claude Opus 5.5/ }))
  await user.type(screen.getByLabelText('메시지'), `${message}{Enter}`)
  return user
}

beforeEach(() => window.history.replaceState(null, '', '/#/new'))
afterEach(() => vi.unstubAllGlobals())

it('offers models with their marks, grouped by provider, without asking for a provider first', async () => {
  serve(() => undefined)
  const user = userEvent.setup()
  show()
  expect(screen.queryByLabelText('제공사')).toBeNull()
  expect(screen.getByLabelText('메시지')).toHaveAttribute('placeholder', '먼저 아래에서 모델을 고르세요')

  await user.click(screen.getByRole('button', { name: '모델 선택' }))
  const menu = await screen.findByRole('menu', { name: '모델' })
  const google = within(menu).getByRole('group', { name: 'Google' })
  expect(within(google).getByRole('menuitemradio', { name: /Gemini 4 Carbon/ })).toHaveTextContent('가장 강한 추론')
  expect(within(menu).getByRole('group', { name: 'Anthropic' }).querySelector('img')).not.toBeNull()

  await user.click(within(google).getByRole('menuitemradio', { name: /Gemini 4 Carbon/ }))
  expect(screen.queryByRole('menu')).toBeNull()
  expect(screen.getByRole('button', { name: /Gemini 4 Carbon/ })).toHaveFocus()
  expect(screen.getByText('메시지와 점검 결과를 Google에 보냅니다.')).toBeInTheDocument()
})

it('offers the reasoning effort levels of the picked model, and sends the one picked', async () => {
  const fetch = serve((path) => {
    if (path.endsWith('/messages')) return sse(['text', { text: 'Hi' }], END)
  })
  const user = userEvent.setup()
  show()
  expect(screen.queryByRole('button', { name: /추론 노력/ })).toBeNull()
  const pick = async (name: RegExp) => {
    await user.click(screen.getByRole('button', { name: /모델 선택|Claude|GPT|Gemini|qwen/ }))
    await user.click(await screen.findByRole('menuitemradio', { name }))
  }

  // Until a level is picked, none is sent and the provider's default is shown.
  await pick(/Claude Opus 5.5/)
  await user.click(screen.getByRole('button', { name: '추론 노력: 중간' }))
  const menu = screen.getByRole('menu', { name: '추론 노력' })
  const levels = within(menu).getAllByRole('menuitemradio')
  expect(levels.map((item) => item.getAttribute('aria-label'))).toEqual(['낮음', '중간 (기본)', '높음', '매우 높음', '최대'])
  expect(within(menu).getByRole('menuitemradio', { name: '중간 (기본)' })).toHaveAttribute('aria-checked', 'true')
  await user.click(within(menu).getByRole('menuitemradio', { name: '매우 높음' }))
  expect(screen.getByRole('button', { name: '추론 노력: 매우 높음' })).toHaveFocus()

  await user.type(screen.getByLabelText('메시지'), 'Go{Enter}')
  expect(sent(fetch, '/messages').body).toEqual({ model: 'anthropic:claude-opus-5-5', effort: 'xhigh', text: 'Go' })

  // A model that takes the level keeps it; one that does not goes back to its default.
  await pick(/GPT-6.2 Sol/)
  expect(screen.getByRole('button', { name: '추론 노력: 매우 높음' })).toBeInTheDocument()
  await pick(/Gemini 4 Carbon/)
  expect(screen.getByRole('button', { name: '추론 노력: 중간' })).toBeInTheDocument()

  // A provider that does not say its default offers "기본", which sends nothing.
  await pick(/GPT-6.2 Sol/)
  await user.click(screen.getByRole('button', { name: '추론 노력: 기본' }))
  expect(screen.getAllByRole('menuitemradio')[0]).toHaveAccessibleName('기본')

  // A model without levels offers none.
  await user.keyboard('{Escape}')
  await pick(/qwen3:8b/)
  expect(screen.queryByRole('button', { name: /추론 노력/ })).toBeNull()
})

it('picks again the model and effort chosen last time in this browser, if they are still offered', async () => {
  serve(() => undefined)
  const user = userEvent.setup()
  show()
  await user.click(screen.getByRole('button', { name: '모델 선택' }))
  await user.click(await screen.findByRole('menuitemradio', { name: /Claude Opus 5.5/ }))
  await user.click(screen.getByRole('button', { name: '추론 노력: 중간' }))
  await user.click(screen.getByRole('menuitemradio', { name: '높음' }))
  cleanup()

  show()
  expect(await screen.findByRole('button', { name: /Claude Opus 5.5/ })).toBeInTheDocument()
  expect(screen.getByRole('button', { name: '추론 노력: 높음' })).toBeInTheDocument()
  cleanup()

  // A level the model does not take falls back to its default.
  localStorage.setItem('vuln-agent.model-choice', JSON.stringify({ model: 'google_genai:gemini-4-carbon', effort: 'xhigh' }))
  show()
  expect(await screen.findByRole('button', { name: '추론 노력: 중간' })).toBeInTheDocument()
  cleanup()

  // A model that is no longer offered is not picked.
  serve(() => undefined, { models: MODELS.filter((model) => model.provider !== 'google_genai') })
  show()
  await user.click(screen.getByRole('button', { name: '모델 선택' }))
  await screen.findByRole('menuitemradio', { name: /Claude Opus 5.5/ })
  expect(screen.getAllByRole('menuitemradio').filter((item) => item.getAttribute('aria-checked') === 'true')).toEqual([])
})

it('starts a conversation with the id the server made', async () => {
  const fetch = serve((path) => {
    if (path === '/api/chat/new/messages') return sse(['text', { text: 'Hello' }], END)
  })
  await start('Hi')
  expect(await screen.findByText('Hello')).toBeInTheDocument()
  expect(fetch.mock.calls.some(([path, init]) => path === '/api/chat' && init?.method === 'POST')).toBe(true)
})

it('puts the message back when the conversation cannot be made', async () => {
  serve((path, init) => {
    if (path === '/api/chat' && init?.method === 'POST') return json({ detail: 'Not implemented yet' }, 501)
  })
  await start('Is web1 safe?')
  expect(await screen.findByRole('alert')).toHaveTextContent('대화를 시작하지 못했습니다.')
  expect(screen.getByLabelText('메시지')).toHaveValue('Is web1 safe?')
})

it('says in its own words why a turn could not start', async () => {
  serve((path) => {
    if (path.endsWith('/messages')) {
      return sse(['error', { detail: 'This conversation is still answering. Wait for it to finish.', code: 'conversation_busy' }])
    }
  })
  await start()
  expect(await screen.findByText(/아직 답하고 있습니다\. 답이 끝난 뒤에 다시 시도해 주세요\./)).toBeInTheDocument()
  expect(screen.queryByText(/still answering/)).toBeNull()
})

it('shows why a hook stopped the turn', async () => {
  serve((path) => {
    if (path.endsWith('/messages')) return sse(['end', { reports: [], stop_reason: 'Stopped as a duplicate' }])
  })
  await start()
  expect(await screen.findByRole('alert')).toHaveTextContent('Stopped as a duplicate')
})

it('says under the message box that the AI can be wrong, before and after a model is picked', async () => {
  serve(() => undefined)
  const user = userEvent.setup()
  show()
  expect(screen.getByText('AI는 실수할 수 있습니다.')).toBeInTheDocument()
  await user.click(screen.getByRole('button', { name: '모델 선택' }))
  await user.click(await screen.findByRole('menuitemradio', { name: /Gemini 4 Carbon/ }))
  expect(screen.getByText('메시지와 점검 결과를 Google에 보냅니다.')).toBeInTheDocument()
  expect(screen.getByText('AI는 실수할 수 있습니다.')).toBeInTheDocument()
})

it('tells what to set when no model is configured', async () => {
  serve(() => undefined, { models: [] })
  const user = userEvent.setup()
  show()
  await user.click(screen.getByRole('button', { name: '모델 선택' }))
  expect(await screen.findByText(/쓸 수 있는 모델이 없습니다/)).toHaveTextContent('ANTHROPIC_API_KEY')
})

it('shows the reply as it is written, before it is finished', async () => {
  // WEB-01: the stream stays open while the text is checked.
  const encoder = new TextEncoder()
  let stream: ReadableStreamDefaultController<Uint8Array> | undefined
  const push = (event: string, data: object) => stream!.enqueue(encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`))
  serve((path) => {
    if (!path.endsWith('/messages')) return undefined
    const body = new ReadableStream<Uint8Array>({ start: (controller) => void (stream = controller) })
    return new Response(body, { headers: { 'Content-Type': 'text/event-stream' } })
  })
  await start('Explain web1')
  await waitFor(() => expect(stream).toBeDefined())

  act(() => push('text', { text: 'web1 allows ' }))
  expect(await screen.findByText('web1 allows')).toBeInTheDocument()
  expect(screen.getByRole('log')).toHaveAttribute('aria-busy', 'true')

  act(() => {
    push('text', { text: 'password login.' })
    push(...END)
    stream!.close()
  })
  expect(await screen.findByText('web1 allows password login.')).toBeInTheDocument()
  await waitFor(() => expect(screen.getByRole('log')).toHaveAttribute('aria-busy', 'false'))
})

it('streams the reply with its steps, then saves the decision through the check API', async () => {
  const seen: object[] = []
  const fetch = serve((path, init) => {
    if (path === '/api/checks/ports/2/trials') return json({ needed: seen.length === 0, trials: seen })
    if (path === '/api/checks/ports/2/try') {
      seen.push(trial('web1'))
      return json(seen[0])
    }
    if (path.endsWith('/messages')) {
      return sse(
        ['text', { text: 'Draft ' }],
        ['tool_start', { tool: 'write_check' }],
        ['tool_end', { tool: 'write_check' }],
        ['text', { text: 'saved' }],
        ['activation_request', { requests: [ACTIVATION] }],
        END,
      )
    }
    if (path === '/api/checks/ports/2') return json(DETAIL)
    if (path === '/api/checks/ports/2/activate' && init?.method === 'POST') return json({})
    if (path.endsWith('/resume')) return sse(['text', { text: 'Active on web1' }], END)
  })
  const user = await start('Write a check for telnet')

  expect(await screen.findByText('Draft')).toBeInTheDocument()
  expect(screen.getByText('saved')).toBeInTheDocument()
  expect(screen.getByRole('list', { name: '에이전트가 한 일' })).toHaveTextContent('점검 작성과 예시 검증')
  const message = sent(fetch, '/messages')
  expect(message.body).toEqual({ model: 'anthropic:claude-opus-5-5', effort: null, text: 'Write a check for telnet' })
  // The conversation has its own address, and shows in the list.
  expect(window.location.hash).toMatch(/^#\/c\/[\w-]+$/)
  const list = screen.getByRole('navigation', { name: '대화 목록' })
  expect(within(list).getByRole('link', { name: 'Write a check for telnet' })).toBeInTheDocument()

  const slip = screen.getByRole('article', { name: 'ports 2버전 활성화 요청' })
  expect(await within(slip).findByText('db1에 적용 중인 1버전에서 바뀐 점')).toBeInTheDocument()
  expect(within(slip).getByText('port 23 is open').closest('.line')).toHaveClass('line-removed')
  expect(screen.getByLabelText('메시지')).toHaveAttribute('placeholder', '위의 요청을 먼저 처리하세요')

  // The verdict on a server is seen first, and stays out of the conversation (SRV-04, AGT-04).
  expect(within(slip).getByRole('button', { name: 'web1에 적용' })).toBeDisabled()
  await user.click(await within(slip).findByRole('button', { name: '돌려 보기' }))
  const tried = within(slip).getByRole('region', { name: '서버에서 돌려 보기' })
  expect(await within(tried).findByText('취약')).toBeInTheDocument()
  expect(sent(fetch, '/try').body).toEqual({ server: 'web1' })
  await user.click(within(slip).getByRole('button', { name: 'web1에 적용' }))
  expect(await screen.findByText('Active on web1')).toBeInTheDocument()
  expect(within(slip).getByText('web1에 적용했습니다.')).toBeInTheDocument()
  expect(within(slip).queryByRole('button', { name: 'web1에 적용' })).toBeNull()
  const decision = sent(fetch, '/activate')
  expect(decision.body).toEqual({ server: 'web1' })
  expect(decision.headers).toMatchObject({ 'X-Vuln-Agent': '1' })
  // Continuing carries no decision: the model reads it from the store.
  expect(sent(fetch, '/resume').body).toEqual({ model: 'anthropic:claude-opus-5-5', effort: null, answers: {} })
})

it('tells a tool that found nothing and one that failed from one that finished', async () => {
  serve((path) =>
    path.endsWith('/messages')
      ? sse(
          ['tool_start', { tool: 'list_servers' }],
          ['tool_end', { tool: 'list_servers', outcome: 'done' }],
          ['tool_start', { tool: 'list_facts' }],
          ['tool_end', { tool: 'list_facts', outcome: 'empty' }],
          ['tool_start', { tool: 'run_check' }],
          ['tool_end', { tool: 'run_check', outcome: 'failed' }],
          ['text', { text: 'No facts yet' }],
          END,
        )
      : undefined,
  )
  await start('What can you check?')

  expect(await screen.findByText('No facts yet')).toBeInTheDocument()
  const steps = within(screen.getByRole('list', { name: '에이전트가 한 일' })).getAllByRole('listitem')
  expect(steps.map((step) => step.className)).toEqual(['step step-done', 'step step-empty', 'step step-failed'])
  // Written out, not told by colour alone; a finished tool stays quiet.
  expect(within(steps[1]).getByText('결과 없음')).toHaveClass('step-state')
  expect(within(steps[2]).getByText('실패')).toHaveClass('step-state')
  expect(within(steps[0]).getByText('끝남')).toHaveClass('visually-hidden')
})

const REPORT = {
  server: 'web1',
  findings: [
    {
      server: 'web1',
      advisory_id: 'CVE-2026-1',
      ecosystem: 'Debian:12',
      package: 'openssl',
      version: '3.0.1',
      fix: 'available',
      fixed_version: '3.0.2',
      location: null,
      malicious: false,
    },
  ],
  check_results: [],
  unknowns: [],
  collected_at: '2026-12-20T09:00:00Z',
  not_covered: [{ subject: '/opt/app/bin/app', reason: 'not covered', detail: 'installed outside a package manager' }],
  nvd_checked: [],
  only_checks: false,
  suppressed: [],
}

it('shows the verdicts code made under the answer, whatever the model wrote (AGT-03)', async () => {
  serve((path) =>
    path.endsWith('/messages')
      ? sse(
          ['tool_start', { tool: 'scan_server' }],
          ['tool_end', { tool: 'scan_server', outcome: 'done' }],
          ['text', { text: 'web1 looks safe' }],
          ['end', { reports: [REPORT], stop_reason: '' }],
        )
      : undefined,
  )
  await start('Is web1 safe?')

  const card = await screen.findByRole('article', { name: '점검 결과' })
  expect(screen.getByText('web1 looks safe')).toBeInTheDocument()
  expect(within(card).getByText('web1')).toBeInTheDocument()
  expect(within(card).getByText('취약')).toHaveClass('verdict-vulnerable')
  expect(card).toHaveTextContent('Debian:12/openssl 3.0.1 CVE-2026-1 · 3.0.2에서 고쳐짐')
  expect(card).toHaveTextContent('점검하지 않은 소프트웨어/opt/app/bin/app: installed outside a package manager')
  expect(card).toHaveTextContent('에 수집')
  expect(screen.queryByRole('note')).not.toBeInTheDocument()
})

it('tells above the verdicts when the text seems to go against them (AGT-02)', async () => {
  serve((path) =>
    path.endsWith('/messages')
      ? sse(['text', { text: 'web1 looks safe' }], ['end', { reports: [REPORT], stop_reason: '', contradicts: true }])
      : undefined,
  )
  await start('Is web1 safe?')
  expect(await screen.findByRole('note')).toHaveTextContent('아래 점검 결과를 따르세요')
})

it('shows a check run by itself without a verdict on the server (CHK-04)', async () => {
  const passed: ServerReport = {
    ...REPORT,
    findings: [],
    not_covered: [],
    check_results: [{ server: 'web1', check: 'tls', status: 'ok', detail: '', unknown: null, version: 3 }],
    only_checks: true,
  }
  serve((path) => (path.endsWith('/messages') ? sse(['end', { reports: [passed], stop_reason: '' }]) : undefined))
  await start('Run tls on web1')

  const card = await screen.findByRole('article', { name: '점검 결과' })
  expect(card).toHaveTextContent('web1 이 점검만 돌렸습니다. 서버 전체의 판정이 아닙니다.')
  // The one verdict is the check's own.
  expect(within(card).getAllByText('양호')).toHaveLength(1)
  expect(card).toHaveTextContent('tls@3 양호')
})

it('shows what NVD found, what it cannot find, and its notice (#108)', async () => {
  const fromNvd: ServerReport = {
    ...REPORT,
    findings: [
      { ...REPORT.findings[0], advisory_id: 'CVE-2026-2', ecosystem: 'NVD', package: 'nginx', version: '1.26.1-1~bookworm', fix: 'fixed upstream', fixed_version: '1.26.2' },
      { ...REPORT.findings[0], advisory_id: 'CVE-2026-3', ecosystem: 'NVD', package: 'nginx', version: '1.26.1-1~bookworm', fix: 'no version range', fixed_version: null },
    ],
    not_covered: [],
    nvd_checked: ['nginx 1.26.1-1~bookworm'],
  }
  serve((path) => (path.endsWith('/messages') ? sse(['end', { reports: [fromNvd], stop_reason: '' }]) : undefined))
  await start('Is web1 safe?')

  const card = await screen.findByRole('article', { name: '점검 결과' })
  expect(card).toHaveTextContent('NVD/nginx 1.26.1-1~bookworm CVE-2026-2 · 업스트림에서 1.26.2에 고쳐짐. 그 저장소에는 아직 없을 수 있음')
  expect(card).toHaveTextContent('CVE-2026-3 · NVD에 버전 범위가 없어 모든 버전을 취약으로 봄')
  expect(card).toHaveTextContent('NVD로 대조한 패키지nginx 1.26.1-1~bookworm')
  expect(card).toHaveTextContent('NVD에 제품 정보가 없는 CVE는 대조하지 못합니다.')
  expect(card).toHaveTextContent('This product uses data from the NVD but is not endorsed or certified by the NVD.')
})

it('shows the verdicts of an earlier answer when the conversation is opened again', async () => {
  const checked = {
    ...REPORT,
    findings: [],
    not_covered: [],
    nvd_checked: [],
    only_checks: false,
    check_results: [
      { server: 'web1', check: 'tls', status: 'unknown', detail: '', unknown: { subject: 'tls', reason: 'timed out', detail: '' }, version: 3 },
    ],
  }
  serve(
    (path) => {
      if (path === '/api/chat/old') {
        return json({
          thread_id: 'old',
          title: 'Check web1',
          entries: [
            { role: 'user', parts: [{ kind: 'text', text: 'Check web1', tool: '' }], reports: [] },
            {
              role: 'agent',
              parts: [
                { kind: 'tool', text: '', tool: 'run_check', outcome: 'done' },
                { kind: 'text', text: 'Checked', tool: '' },
              ],
              reports: [checked],
            },
          ],
          requests: [],
        })
      }
    },
    { conversations: [{ thread_id: 'old', title: 'Check web1', updated: new Date().toISOString() }] },
  )
  const user = userEvent.setup()
  show()
  const list = screen.getByRole('navigation', { name: '대화 목록' })
  await user.click(await within(list).findByRole('link', { name: 'Check web1' }))

  const card = await screen.findByRole('article', { name: '점검 결과' })
  // Unknown on the server and on the check, never shown as ok (CHK-04).
  expect(within(card).getAllByText('확인 불가')).toHaveLength(2)
  expect(card).toHaveTextContent('tls@3 확인 불가 시간 초과')
  expect(screen.getAllByRole('article', { name: '점검 결과' })).toHaveLength(1)
})

it('saves each root decision through the server API, and goes on once every file has one (SRV-05)', async () => {
  const ROOT = {
    id: 'r1',
    type: 'root',
    server: 'web1',
    files: [
      { fact: 'sshd.password_authentication', path: '/etc/ssh/sshd_config' },
      { fact: 'sudoers.nopasswd', path: '/etc/sudoers' },
    ],
  }
  const fetch = serve((path, init) => {
    if (path.endsWith('/messages')) return sse(['tool_start', { tool: 'scan_server' }], ['activation_request', { requests: [ROOT] }], END)
    const root = /^\/api\/servers\/web1\/root\/(.+)$/.exec(path)
    if (root && init?.method === 'POST') return json({ server: 'web1', fact: root[1], path: '', decision: 'once' })
    if (path.endsWith('/resume')) return sse(['text', { text: 'Collected again' }], END)
  })
  const user = await start('Scan web1')

  const card = await screen.findByRole('article', { name: 'web1의 root 읽기 요청' })
  await user.click(within(within(card).getByRole('group', { name: '/etc/ssh/sshd_config' })).getByRole('button', { name: '이번만' }))
  const saved = sent(fetch, '/root/sshd.password_authentication')
  expect(saved.body).toEqual({ decision: 'once' })
  expect(saved.headers).toMatchObject({ 'X-Vuln-Agent': '1' })
  expect(fetch.mock.calls.some(([path]) => path.endsWith('/resume'))).toBe(false)

  await user.click(within(within(card).getByRole('group', { name: '/etc/sudoers' })).getByRole('button', { name: '거부' }))
  expect(await screen.findByText('Collected again')).toBeInTheDocument()
  expect(sent(fetch, '/root/sudoers.nopasswd').body).toEqual({ decision: 'deny' })
  // Continuing carries no decision: the collection reads them from the store.
  expect(sent(fetch, '/resume').body).toEqual({ model: 'anthropic:claude-opus-5-5', effort: null, answers: {} })
})

it('continues only after every request is settled, with the answers to the questions', async () => {
  const fetch = serve((path) => {
    if (path.endsWith('/messages')) return sse(['text', { text: 'Two things' }], ['activation_request', { requests: [ACTIVATION, QUESTION] }], END)
    if (path === '/api/checks/ports/2') return json(DETAIL)
    if (path.endsWith('/dismiss')) return json({})
    if (path.endsWith('/resume')) return sse(['text', { text: 'Collecting' }], END)
  })
  const user = await start()

  // A reply that is not streamed still shows.
  expect(await screen.findByText('Two things')).toBeInTheDocument()
  await user.click(screen.getByRole('checkbox', { name: /web1/ }))
  await user.click(screen.getByRole('checkbox', { name: '직접 입력' }))
  await user.type(screen.getByLabelText('직접 입력한 답'), 'mail1')
  await user.click(screen.getByRole('button', { name: '답하기' }))
  expect(screen.getByText('답: web1, mail1')).toBeInTheDocument()
  expect(fetch.mock.calls.some(([path]) => path.endsWith('/resume'))).toBe(false)

  await user.click(screen.getByRole('button', { name: '적용하지 않기' }))
  expect(await screen.findByText('Collecting')).toBeInTheDocument()
  expect(sent(fetch, '/resume').body.answers).toEqual({ q1: ['web1', 'mail1'] })
})

it('keeps the request open when the decision cannot be saved', async () => {
  serve((path) => {
    if (path.endsWith('/messages')) return sse(['activation_request', { requests: [ACTIVATION] }], END)
    if (path === '/api/checks/ports/2') return json(DETAIL)
    if (path.endsWith('/activate')) return json({ detail: 'Not implemented yet' }, 501)
  })
  const user = await start()
  const apply = await screen.findByRole('button', { name: '모든 서버에 적용' })
  await waitFor(() => expect(apply).toBeEnabled())
  await user.click(apply)
  expect(await screen.findByRole('alert')).toHaveTextContent('결정을 저장하지 못했습니다. 처리하는 동안 문제가 생겼습니다.자세히HTTP 501: Not implemented yet')
  expect(screen.getByRole('button', { name: '모든 서버에 적용' })).toBeEnabled()
})

it('lets the user go on without deciding', async () => {
  const fetch = serve((path) => {
    if (path.endsWith('/messages')) return sse(['activation_request', { requests: [ACTIVATION, QUESTION] }], END)
    if (path === '/api/checks/ports/2') return json(DETAIL)
    if (path.endsWith('/resume')) return sse(['text', { text: 'Fine' }], END)
  })
  const user = await start()
  await user.click(await screen.findByRole('button', { name: '지금 정하지 않고 대화 계속' }))
  expect(await screen.findByText('Fine')).toBeInTheDocument()
  expect(screen.getByText(/초안으로 남았습니다/)).toBeInTheDocument()
  expect(screen.getByText('답하지 않고 넘어갔습니다.')).toBeInTheDocument()
  expect(fetch.mock.calls.some(([path]) => /activate|dismiss/.test(path))).toBe(false)
})

it('lets the user pick another model after a failure', async () => {
  serve((path) => (path.endsWith('/messages') ? sse(['model_failure', { kind: 'refusal', reason: 'cyber' }]) : undefined))
  await start('Hi')
  expect(await screen.findByRole('alert')).toHaveTextContent(/^모델이 답을 거부했습니다\. .*자세히cyber/)
  expect(screen.getByRole('button', { name: '다시 시도' })).toBeEnabled()
})

it('opens an earlier conversation with the request it is waiting on, and deletes it', async () => {
  const fetch = serve(
    (path, init) => {
      if (path === '/api/chat/old' && init?.method === 'DELETE') return new Response(null, { status: 204 })
      if (path === '/api/chat/old') {
        return json({
          thread_id: 'old',
          title: 'Scan web1',
          entries: [
            { role: 'user', parts: [{ kind: 'text', text: 'Scan web1', tool: '' }] },
            {
              role: 'agent',
              parts: [
                { kind: 'tool', text: '', tool: 'list_servers', outcome: 'failed' },
                // Kept before outcomes were: shown as finished.
                { kind: 'tool', text: '', tool: 'scan_server' },
                { kind: 'text', text: 'Which servers next?', tool: '' },
              ],
            },
          ],
          requests: [QUESTION],
        })
      }
    },
    { conversations: [{ thread_id: 'old', title: 'Scan web1', updated: new Date().toISOString() }] },
  )
  vi.mocked(askConfirm).mockResolvedValue(true)
  const user = userEvent.setup()
  show()
  const list = screen.getByRole('navigation', { name: '대화 목록' })
  expect(await within(list).findByRole('heading', { name: '오늘' })).toBeInTheDocument()
  await user.click(within(list).getByRole('link', { name: 'Scan web1' }))

  expect(await screen.findByText('Which servers next?')).toBeInTheDocument()
  expect(screen.getByText('Scan web1', { selector: '.user-bubble' })).toBeInTheDocument()
  const steps = within(screen.getByRole('list', { name: '에이전트가 한 일' })).getAllByRole('listitem')
  expect(steps.map((step) => step.className)).toEqual(['step step-failed', 'step step-done'])
  expect(steps[1]).toHaveTextContent('서버 수집과 판정')
  expect(screen.getByRole('button', { name: '답하기' })).toBeInTheDocument()
  expect(window.location.hash).toBe('#/c/old')

  await user.click(within(list).getByRole('button', { name: 'Scan web1 삭제' }))
  const [, init] = fetch.mock.calls.find(([path, init]) => path === '/api/chat/old' && init?.method === 'DELETE')!
  expect(init!.headers).toMatchObject({ 'X-Vuln-Agent': '1' })
  expect(await screen.findByRole('heading', { name: '무엇을 점검할까요?' })).toBeInTheDocument()
})

it('opens the servers from the sidebar and keeps them in the address', async () => {
  serve(() => undefined)
  const user = userEvent.setup()
  show()
  await user.click(screen.getByRole('button', { name: '서버' }))
  expect(await screen.findByRole('link', { name: 'web1' })).toBeInTheDocument()
  expect(screen.getByRole('heading', { level: 1, name: '서버' })).toBeInTheDocument()
  expect(screen.getByRole('button', { name: '서버' })).toHaveAttribute('aria-current', 'page')
  expect(window.location.hash).toBe('#/servers')
  expect(screen.queryByLabelText('메시지')).toBeNull()

  await user.click(screen.getByRole('button', { name: '새 대화' }))
  expect(await screen.findByRole('heading', { name: '무엇을 점검할까요?' })).toBeInTheDocument()
  expect(window.location.hash).toBe('#/new')
})

it('starts every page at its top, and leaves the same page where it is', async () => {
  serve(() => undefined)
  const user = userEvent.setup()
  window.history.replaceState(null, '', '/#/servers')
  show()
  await screen.findByRole('link', { name: 'web1' })
  const box = document.querySelector('.scroll')!
  box.scrollTop = 300
  // Closing and opening the sidebar draws the same page again.
  await user.click(screen.getByRole('button', { name: '사이드바 닫기' }))
  await user.click(screen.getByRole('button', { name: '사이드바 열기' }))
  expect(box.scrollTop).toBe(300)

  await user.click(screen.getByRole('button', { name: '점검 규칙' }))
  expect(document.querySelector('.scroll')).toBe(box)
  expect(box.scrollTop).toBe(0)

  box.scrollTop = 300
  act(() => {
    window.location.hash = '#/servers/web1/settings'
  })
  await waitFor(() => expect(box.scrollTop).toBe(0))
  box.scrollTop = 300
  await user.click(screen.getByRole('button', { name: '새 대화' }))
  expect(box.scrollTop).toBe(0)
})

it('points to the servers when none is registered', async () => {
  serve((path) => (path === '/api/servers' ? json([]) : undefined))
  show()
  const link = await screen.findByRole('link', { name: '서버 화면' })
  expect(link).toHaveAttribute('href', '#/servers')
})

it('says so when a conversation is gone from the server', async () => {
  serve((path) => (path === '/api/chat/gone' ? json({ detail: 'No such conversation' }, 404) : undefined))
  window.history.replaceState(null, '', '/#/c/gone')
  show()
  expect(await screen.findByText(/이 대화가 서버에 없습니다/)).toBeInTheDocument()
})

it('does not send while Hangul is being composed', async () => {
  const fetch = serve(() => undefined)
  const user = userEvent.setup()
  show()
  await user.click(screen.getByRole('button', { name: '모델 선택' }))
  await user.click(await screen.findByRole('menuitemradio', { name: /Claude Opus 5.5/ }))
  const box = screen.getByLabelText('메시지')
  fireEvent.change(box, { target: { value: '안녕' } })
  fireEvent.keyDown(box, { key: 'Enter', isComposing: true })
  expect(fetch.mock.calls.some(([path]) => path.endsWith('/messages'))).toBe(false)
})

it('disables missing models, ignores a saved unavailable choice and skips it with arrow keys', async () => {
  localStorage.setItem('vuln-agent.model-choice', JSON.stringify({ model: MODELS[1].id }))
  serve(() => undefined, { models: MODELS.map((model) => ({ ...model, available: model.provider !== 'openai' })) })
  const user = userEvent.setup()
  show()
  await user.click(screen.getByRole('button', { name: '모델 선택' }))
  const unavailable = await screen.findByRole('menuitemradio', { name: /GPT-6.2 Sol.*사용 불가/ })
  expect(unavailable).toBeDisabled()
  expect(unavailable).toHaveAttribute('aria-checked', 'false')
  expect(screen.getByLabelText('메시지')).toHaveAttribute('placeholder', '먼저 아래에서 모델을 고르세요')
  screen.getByRole('menuitemradio', { name: /Claude Opus/ }).focus()
  await user.keyboard('{ArrowDown}')
  expect(screen.getByRole('menuitemradio', { name: /Gemini 4 Carbon/ })).toHaveFocus()
})

it('checks the server cache when reopening the picker and drops a revoked choice', async () => {
  let available = true
  serve((path) => path === '/api/models' ? json([{ ...MODELS[1], available }]) : undefined)
  const user = userEvent.setup()
  show()
  await user.click(screen.getByRole('button', { name: '모델 선택' }))
  await user.click(await screen.findByRole('menuitemradio', { name: /GPT-6.2 Sol/ }))
  available = false
  await user.click(screen.getByRole('button', { name: /GPT-6.2 Sol/ }))
  expect(await screen.findByRole('menuitemradio', { name: /사용 불가/ })).toBeDisabled()
  expect(screen.getByLabelText('메시지')).toHaveAttribute('placeholder', '먼저 아래에서 모델을 고르세요')
})

it('goes on with a remediation conversation once its command is over, with no approval in the answer (REM-01)', async () => {
  const COMMAND = { id: 7, server: 'web1', account: 'fixer', command: 'id', reason: 'Who', proposed_at: '2026-12-22T01:00:00Z', unusual: [], long_gap: false, overdue: false, decided_by: null, decided_at: null, exit_code: null, ended_at: null, from_runbook: false }
  let state = 'waiting'
  const fetch = serve(
    (path, init) => {
      if (path === '/api/chat/fix1') {
        return json({ thread_id: 'fix1', title: 'Fix it', entries: [], requests: [{ id: 'c1', type: 'command', command: 7, server: 'web1' }], work_server: 'web1' })
      }
      if (path === '/api/servers/web1/work-account') return json({ user: 'fixer', authorized_key: null, unlocked: true })
      if (path === '/api/commands/7/deny' && init?.method === 'POST') state = 'denied'
      if (path.startsWith('/api/commands/7')) return json({ ...COMMAND, state })
      if (path.endsWith('/resume')) return sse(['text', { text: 'All right, not that one' }], END)
    },
    { conversations: [{ thread_id: 'fix1', title: 'Fix it', updated: new Date().toISOString(), work_server: 'web1' }] },
  )
  window.history.replaceState(null, '', '#/c/fix1')
  const user = userEvent.setup()
  show()
  expect(await screen.findByRole('region', { name: '조치 모드' })).toHaveTextContent('web1에서 실행할 명령을 제안하고')
  await user.click(await screen.findByRole('button', { name: '거부' }))
  expect(await screen.findByText('All right, not that one')).toBeInTheDocument()
  expect(sent(fetch, '/resume').body).toMatchObject({ answers: {} })
})

it('counts what waits for the administrator beside the pages, and names the tab after the page', async () => {
  const people = [{ status: 'pending' }, { status: 'approved' }, { status: 'pending' }]
  serve((path) => (path === '/api/users' ? json(people) : path === '/api/checks/drafts' ? json([]) : undefined))
  const user = userEvent.setup()
  show()
  expect(await screen.findByRole('button', { name: /^사용자 ?2건 대기$/ })).toBeInTheDocument()
  // Nothing waits there: no zero.
  expect(screen.getByRole('button', { name: '점검 규칙' })).toBeInTheDocument()
  expect(document.title).toBe('vuln-agent')
  await user.click(screen.getByRole('button', { name: '서버' }))
  expect(document.title).toBe('서버 - vuln-agent')
})

it('closes the sidebar with Escape only where it lies over the page', async () => {
  serve(() => undefined)
  const user = userEvent.setup()
  show()
  await user.keyboard('{Escape}')
  expect(screen.getByLabelText('사이드바')).toBeInTheDocument()
  vi.stubGlobal('matchMedia', () => ({ matches: false }))
  await user.keyboard('{Escape}')
  expect(screen.queryByLabelText('사이드바')).toBeNull()
})

it('says that a turn was stopped, not that a model has to be changed, at the call limit', async () => {
  serve((path) => (path.endsWith('/messages') ? sse(['model_failure', { kind: 'limit', reason: 'called 40 times' }]) : undefined))
  await start('Hi')
  const notice = await screen.findByRole('alert')
  expect(notice).toHaveTextContent(/너무 여러 번 써서 멈췄습니다/)
  expect(notice).not.toHaveTextContent('다른 모델')
  expect(screen.getByRole('button', { name: '다시 시도' })).toBeEnabled()
})
