/**
 * Made-up answers for `?preview` in development, so the screen can be seen without a server or a
 * model. Nothing here is built into the app: main.tsx loads it only in the development server.
 */

import type { AttemptSummary, ClassificationDetail, ClassificationSummary, DecisionSummary } from '../api/client'
import type { ToolOutcome } from '../api/events'

type Event = [name: string, data: object, delay?: number]

// `?preview&signin` starts signed out, to see the sign-in pages; `&user` signs in as an
// ordinary user, who sees no administrator pages or decisions.
const search = new URLSearchParams(location.search)
let signedIn = !search.has('signin')
const ADMIN = !search.has('user')

// The QR code of a made-up secret, made by the server's encoder (segno).
const PREVIEW_SECRET = 'PREVIEWAAAAPREVIEWAAAAPREVIEWAAA'
const PREVIEW_QR = [
  '11111110100110100100000100001001001111111',
  '10000010001110111101000011101001101000001',
  '10111010011010100000111010110100001011101',
  '10111010111001101110111111110000101011101',
  '10111010100100000111010001001110001011101',
  '10000010111001100101011001100101001000001',
  '11111110101010101010101010101010101111111',
  '00000000100110000100011110011111000000000',
  '10001011110101010101110010101111111111001',
  '10110101100010111000000101111010100110001',
  '01111010111100000100100101011000011001101',
  '11100000010001101100110110010101001101001',
  '00010011110000111001001111000100010100010',
  '00011101100011100001110011111010001011100',
  '10110111001011010000111101110000001001001',
  '11111000111011101100010010100101101011010',
  '10010011101010000111111011000000010101010',
  '00111001100110111000011111101011011111000',
  '01010111101100101100100110110010100001001',
  '11000000101000111110101100011100000101000',
  '01011010001101011011101010011101110001100',
  '11011001000100000001010000001110011110001',
  '01101011100011001110110111110010111000001',
  '10110100001100111100010100110110101011010',
  '11101111010010110111111110011101010011000',
  '00000100010010111010000101011000100110111',
  '01010110110111111000111110110110001010001',
  '01010001010001011101110110100110000001010',
  '10010010011011010001101001010100110000010',
  '10001100111011000111000111011000001111010',
  '00101011010000000111001110010110101001101',
  '00010100000100001111110110111110111111001',
  '11101110110111101100011111010001111111010',
  '00000000111111001100001001101001100010111',
  '11111110101000101010111111011110101011011',
  '10000010011011000001010100100101100011001',
  '10111010111011111001100010101101111110110',
  '10111010011000100011001001010010110000001',
  '10111010011111110100111101111110010000101',
  '10000010000110111010010010010100111100011',
  '11111110111100011101111000000100111011010',
]

const RECOVERY = ['K7QPM-WX3RT', 'H2NVD-8EJYC', 'R4TBZ-QM6KP', 'F9WXA-3HDNE', 'M5JRT-2CQVB', 'P8KZE-W7NAF', 'D3HMV-X9QTR', 'Y6BCP-4KJWE', 'T2RNQ-H5MZD', 'W9EFK-6TPXA']

let users = [
  { id: 1, login: 'admin', role: 'admin', status: 'approved', created_at: '2026-12-01T09:00:00Z', approved_at: null, can_sign_in: true },
  { id: 2, login: 'kim', role: 'user', status: 'approved', created_at: '2026-12-10T09:00:00Z', approved_at: '2026-12-10T10:00:00Z', can_sign_in: true },
  { id: 3, login: 'lee', role: 'user', status: 'pending', created_at: '2026-12-19T09:00:00Z', approved_at: null, can_sign_in: true },
  { id: 4, login: 'park', role: 'user', status: 'approved', created_at: '2026-11-20T09:00:00Z', approved_at: '2026-11-20T10:00:00Z', can_sign_in: false },
]

const PREVIOUS = `// Telnet must not listen.
fact("port.23.open") == true`

const SOURCE = `// Telnet must not listen, on its own port or the usual spare one.
fact("port.23.open") == true
  || fact("port.2323.open") == true`

const DETAIL = {
  name: 'telnet_open',
  version: 2,
  author: 'model',
  activation: 'draft',
  source: SOURCE,
  replaces: { version: 1, source: PREVIOUS, advisories: [], servers: ['db1', 'web1'] },
  advisories: [],
  unusual_characters: [],
  examples: [
    { expected: 'vulnerable', facts: { 'port.23.open': true, 'port.2323.open': false }, packages: [] },
    { expected: 'vulnerable', facts: { 'port.23.open': false, 'port.2323.open': true }, packages: [] },
    { expected: 'ok', facts: { 'port.23.open': false, 'port.2323.open': false }, packages: [] },
    { expected: 'unknown', facts: {}, packages: [] },
  ],
}

/** What the administrator saw of the draft, the latest on each server. */
let trials: { result: { server: string } }[] = []

let decided = '결정하지 않았습니다'

// A made-up public line, as the agent shows for a key it made (#115). mail1 stands for a server
// registered on the command line with a key of its own, which has no line to show.
const LINE = 'restrict ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHByZXZpZXcta2V5LW5vdC1yZWFsLWF0LWFsbC0wMQ vuln-agent'
let servers = ['web1', 'db1', 'mail1'].map((name) => ({
  name,
  user: 'scan',
  address: 'preview',
  port: 22,
  authorized_key: name === 'mail1' ? null : LINE,
}))
const HOST_KEY = {
  algorithm: 'ssh-ed25519',
  fingerprint: 'SHA256:cjn2gImHOtf+sf/0Uz2dbEmh/rADBS0A1J5guoqN0dQ',
  server_file: '/etc/ssh/ssh_host_ed25519_key.pub',
}

const DAY = 24 * 60 * 60 * 1000

// How new vulnerabilities were classified (AGT-05): one of each status and category. What the
// model wrote holds markup and a Markdown link, to show that the page keeps them as text (SEC-06).
const ago = (hours: number) => new Date(Date.now() - hours * 60 * 60 * 1000).toISOString()
const row = (advisory_id: string, category: string | null, servers: string[], rest: Partial<ClassificationSummary>): ClassificationSummary => ({
  advisory_id,
  category,
  servers,
  status: 'not_asked',
  triage: null,
  decided_by: null,
  failure: null,
  error_type: null,
  failures_in_a_row: null,
  data_changed: false,
  ...rest,
})
const attempt = (hours: number, kind: AttemptSummary['kind'], rest: Partial<AttemptSummary> = {}): AttemptSummary => ({
  at: ago(hours),
  fingerprint: 'preview',
  current: true,
  kind,
  triage: null,
  reason: null,
  returned_text: null,
  refusal_reason: null,
  error_type: null,
  caused_by_request: false,
  ...rest,
})
let classifications: ClassificationSummary[] = [
  row('CVE-2026-41001', 'new', ['web1', 'db1'], { status: 'decided', triage: 'check_needed', decided_by: 'admin', data_changed: true }),
  row('CVE-2026-41002', 'new', ['web1'], { status: 'answered', triage: 'no_further_check' }),
  row('CVE-2026-41003', 'new', ['db1'], { status: 'needs_person', failure: 'invalid', failures_in_a_row: 3 }),
  row('CVE-2026-41004', 'kev', ['mail1'], { status: 'unclassified', failure: 'error', error_type: 'TimeoutError', failures_in_a_row: 0 }),
  row('CVE-2026-41005', 'kev', ['web1', 'mail1'], {}),
  row('MAL-2026-1234', 'malicious', ['web1'], { status: 'by_code' }),
  row('CVE-2025-39999', null, [], { status: 'decided', triage: 'matching_is_enough', decided_by: 'admin' }),
]
const classificationDecisions: Record<string, DecisionSummary> = {
  'CVE-2026-41001': { triage: 'check_needed', decided_by: 'admin', at: ago(30) },
  'CVE-2025-39999': { triage: 'matching_is_enough', decided_by: 'admin', at: ago(24 * 40) },
}
const classificationAttempts: Record<string, AttemptSummary[]> = {
  'CVE-2026-41001': [
    attempt(50, 'answer', {
      current: false,
      triage: 'no_further_check',
      reason: '설정과 상관없이 쓰는 방식에 달렸습니다. <img src=x onerror=alert(1)> [자세히](https://example.com/advisory)',
    }),
  ],
  'CVE-2026-41002': [
    attempt(5, 'answer', {
      triage: 'no_further_check',
      reason: '실행 중의 입력에 달려 스냅숏으로는 알 수 없습니다.\n**굵게** 쓴 글과 <b>태그</b>도 그대로 보입니다.',
    }),
  ],
  'CVE-2026-41003': [
    attempt(9, 'refusal', { refusal_reason: 'cyber <script>alert(1)</script>' }),
    attempt(6, 'invalid', { returned_text: '답: 점검 필요 <img src=x onerror=alert(1)>\n[여기](https://example.com/x)를 보세요.' }),
    attempt(3, 'invalid', { returned_text: '```json\n{"triage": "maybe"}\n```' }),
  ],
  'CVE-2026-41004': [attempt(2, 'error', { error_type: 'TimeoutError' })],
}
// Reasoning effort levels as LangChain's model profiles give them.
const CLAUDE_EFFORTS = ['low', 'medium', 'high', 'xhigh', 'max']
const MODEL = (
  id: string,
  name: string,
  provider: string,
  label: string,
  destination: string,
  efforts: string[] = [],
  default_effort: string | null = null,
) => ({
  id: `${provider}:${id}`,
  name,
  provider,
  available: true,
  provider_label: label,
  destination,
  efforts,
  default_effort,
})
const MODELS = [
  MODEL('claude-fable-5-2', 'Claude Fable 5.2', 'anthropic', 'Anthropic', 'Anthropic', CLAUDE_EFFORTS, 'high'),
  MODEL('claude-opus-5-5', 'Claude Opus 5.5', 'anthropic', 'Anthropic', 'Anthropic', CLAUDE_EFFORTS, 'medium'),
  MODEL('claude-sonnet-5-5', 'Claude Sonnet 5.5', 'anthropic', 'Anthropic', 'Anthropic', CLAUDE_EFFORTS, 'high'),
  MODEL('claude-haiku-5-5', 'Claude Haiku 5.5', 'anthropic', 'Anthropic', 'Anthropic'),
  MODEL('gpt-6.3-astra', 'GPT-6.3 Astra', 'openai', 'OpenAI', 'OpenAI'),
  MODEL('gpt-6.2-sol', 'GPT-6.2 Sol', 'openai', 'OpenAI', 'OpenAI', ['low', 'medium', 'high', 'xhigh', 'max']),
  MODEL('gemini-4-carbon', 'Gemini 4 Carbon', 'google_genai', 'Google', 'Google', ['low', 'medium', 'high'], 'medium'),
  MODEL('gemini-4-hydrogen', 'Gemini 4 Hydrogen', 'google_genai', 'Google', 'Google', ['low', 'medium', 'high', 'xhigh'], 'high'),
  MODEL('qwen3:32b', 'qwen3:32b', 'openai_compatible', 'OpenAI-compatible server', 'llm.internal:8000'),
]

// Earlier conversations, as the server would list and return them.
const user = (text: string) => ({ role: 'user', parts: [{ kind: 'text', text, tool: '' }] })
const agent = (...parts: [string, string][]) => ({
  role: 'agent',
  parts: parts.map(([kind, value]) => (kind === 'tool' ? { kind, text: '', tool: value } : { kind, text: value, tool: '' })),
})
/** The verdicts a tool made on a server, as the server sends them. */
function report(server: string, checks: [string, number, string, string?][], unknowns: [string, string][] = []) {
  return {
    server,
    findings: [],
    check_results: checks.map(([check, version, status, reason]) => ({
      server,
      check,
      status,
      detail: '',
      unknown: reason ? { subject: check, reason, detail: '' } : null,
      version,
    })),
    unknowns: unknowns.map(([subject, reason]) => ({ subject, reason, detail: '' })),
    collected_at: new Date(Date.now() - 2 * 60_000).toISOString(),
    not_covered: [],
    nvd_checked: [],
    only_checks: false,
  }
}

const conversations = new Map<string, { title: string; updated: number; entries: object[] }>([
  [
    'preview-ssh',
    {
      title: 'db1의 SSH 설정 점검 결과 설명해 줘',
      updated: Date.now() - DAY,
      entries: [
        user('db1의 SSH 설정 점검 결과 설명해 줘'),
        {
          ...agent(
            ['tool', 'scan_server'],
            ['text', 'db1의 최신 스냅숏에서 `PermitRootLogin`이 `yes`라서 **취약**입니다. root로 바로 로그인할 수 있으니 `no`나 `prohibit-password`로 바꾸기를 권합니다.'],
          ),
          reports: [report('db1', [['sshd_root_login', 1, 'vulnerable'], ['sshd_password_auth', 1, 'ok']])],
        },
      ],
    },
  ],
  [
    'preview-kernel',
    {
      title: 'mail1 커널 CVE 해당 여부',
      updated: Date.now() - 9 * DAY,
      entries: [
        user('mail1 커널 CVE 해당 여부'),
        agent(['tool', 'list_facts'], ['text', '커널 버전은 사실 목록에 있지만 mail1의 마지막 수집이 실패해 **확인 불가**입니다.']),
      ],
    },
  ],
])

export function installPreviewApi() {
  const real = window.fetch.bind(window)
  window.fetch = async (input, init) => {
    const href = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    const url = new URL(href, location.href)
    if (!url.pathname.startsWith('/api/')) return real(input, init)
    await wait(150)
    const body = init?.body ? JSON.parse(String(init.body)) : {}
    return answer(url.pathname, init?.method ?? 'GET', body)
  }
}

function answer(path: string, method: string, body: Record<string, unknown>): Response {
  if (path === '/api/auth') {
    return json({ production: true, user: signedIn ? { login: ADMIN ? 'admin' : 'kim', admin: ADMIN } : null })
  }
  if (path === '/api/auth/enroll') return json({ token: 'preview', secret: PREVIEW_SECRET, qr: PREVIEW_QR })
  if (path === '/api/auth/sign-in') {
    // A code of zeros stands for a wrong one.
    if (body.code === '000000') return json({ detail: 'The login, password or code is wrong', outcome: 'wrong' }, 401)
    signedIn = true
    return json({ production: true, user: { login: String(body.login), admin: ADMIN } })
  }
  if ((path === '/api/auth/sign-up' || path === '/api/auth/set-up') && body.code === '000000') {
    return json({ detail: "The code does not match the authenticator app: check the app's time", code: 'code_mismatch' }, 400)
  }
  if (path === '/api/auth/sign-up' && body.login === 'admin') {
    return json({ detail: "The login 'admin' is taken", code: 'login_taken' }, 400)
  }
  if (path === '/api/auth/sign-up') return json({ codes: RECOVERY }, 201)
  if (path === '/api/auth/set-up') return json({ codes: RECOVERY })
  if (path === '/api/auth/sign-out') {
    signedIn = false
    return new Response(null, { status: 204 })
  }
  if (path === '/api/users') return json(users)
  const change = /^\/api\/users\/(\d+)\/([a-z-]+)$/.exec(path)
  if (change) {
    const id = Number(change[1])
    const login = users.find((u) => u.id === id)?.login ?? ''
    if (change[2] === 'setup-code') return json({ login, code: 'QX7M-2KPD-W9RT-HC4N', hours: 24 })
    const changed = (u: (typeof users)[number]) =>
      change[2] === 'approve'
        ? { ...u, status: 'approved' }
        : change[2] === 'disable'
          ? { ...u, status: 'disabled' }
          : { ...u, role: String(body.role) }
    users = users.map((u) => (u.id === id ? changed(u) : u))
    return json(users.find((u) => u.id === id))
  }
  if (path === '/api/models') return json(MODELS)
  if (path === '/api/chat' && method === 'POST') return json({ id: crypto.randomUUID().replaceAll('-', '') })
  if (path === '/api/chat') {
    return json(
      [...conversations]
        .map(([thread_id, c]) => ({ thread_id, title: c.title, updated: new Date(c.updated).toISOString() }))
        .sort((a, b) => b.updated.localeCompare(a.updated)),
    )
  }
  const thread = /^\/api\/chat\/([^/]+)$/.exec(path)?.[1]
  if (thread && method === 'DELETE') {
    conversations.delete(thread)
    return new Response(null, { status: 204 })
  }
  if (thread) {
    const found = conversations.get(thread)
    if (!found) return json({ detail: 'No such conversation', code: 'conversation_missing' }, 404)
    return json({ thread_id: thread, title: found.title, entries: found.entries, requests: [] })
  }
  if (path === '/api/servers' && method === 'POST') {
    if (servers.some((server) => server.name === body.name)) {
      return json({ detail: `The name '${String(body.name)}' is already registered`, code: 'server_name_taken' }, 400)
    }
    const added = {
      name: String(body.name),
      user: String(body.user),
      address: String(body.address),
      port: Number(body.port),
      authorized_key: LINE,
    }
    servers.push(added)
    return json(added, 201)
  }
  if (path === '/api/servers') return json(servers)
  if (path === '/api/servers/host-key') {
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/.test(String(body.name))) {
      return json({ detail: 'A server name is up to 63 letters, digits, dots, dashes and underscores', code: 'server_name_invalid' }, 400)
    }
    return json(HOST_KEY)
  }
  const server = /^\/api\/servers\/([^/]+)(\/test)?$/.exec(path)
  if (server && method === 'DELETE') {
    servers = servers.filter((s) => s.name !== decodeURIComponent(server[1]))
    return new Response(null, { status: 204 })
  }
  if (server?.[2]) {
    const name = decodeURIComponent(server[1])
    // mail1 stands for a server that does not answer.
    if (name === 'mail1') {
      return json({ server: name, connected: false, system: null, kernel: null, reason: 'timed out', detail: 'no connection within 10 seconds' })
    }
    return json({ server: name, connected: true, system: 'Debian GNU/Linux 12 (bookworm)', kernel: '6.1.0-21-amd64', reason: null, detail: null })
  }
  // Checks applied to all servers, which a server registered later is asked about (SRV-04).
  if (path === '/api/checks/all-servers') {
    return json([
      { name: 'ssh_password_login', version: 3, author: 'model', activation: 'active on db1, web1' },
      { name: 'telnet_open', version: 1, author: 'model', activation: 'active on db1, web1' },
    ])
  }
  const offered = /^\/api\/checks\/(ssh_password_login\/3|telnet_open\/1)\/activate$/.exec(path)
  if (offered) return json({ name: offered[1].split('/')[0], version: Number(offered[1].split('/')[1]), author: 'model', activation: 'active' })
  if (path === '/api/checks/telnet_open/2') return json(DETAIL)
  if (path === '/api/checks/telnet_open/2/trials') return json({ needed: trials.length === 0, trials })
  if (path === '/api/checks/telnet_open/2/try') {
    // mail1 was never collected, so there is nothing to judge.
    const server = String(body.server)
    const never = server === 'mail1'
    const status = never ? 'unknown' : server === 'web1' ? 'vulnerable' : 'ok'
    const { check_results, collected_at } = report(server, [['telnet_open', 2, status]])
    const unknown = never ? { subject: 'snapshot', reason: 'not collected', detail: '' } : null
    const trial = {
      result: { ...check_results[0], unknown },
      applies: true,
      collected_at: never ? null : collected_at,
      tried_at: never ? null : new Date().toISOString(),
    }
    if (!never) trials = [...trials.filter((seen) => seen.result.server !== server), trial]
    return json(trial)
  }
  if (path === '/api/checks/telnet_open/2/activate') {
    decided = body.server ? `${body.server}에 적용되었습니다` : '모든 서버에 적용되었습니다'
    return json({ ...DETAIL, activation: 'active' })
  }
  if (path === '/api/checks/telnet_open/2/dismiss') {
    decided = 'Dismiss되었습니다'
    return json({ ...DETAIL, activation: 'dismissed' })
  }
  if (path.endsWith('/messages')) {
    const id = path.split('/')[3]
    const text = String(body.text)
    const known = conversations.get(id)
    conversations.set(id, { title: known?.title ?? text.slice(0, 40), updated: Date.now(), entries: known?.entries ?? [user(text)] })
    if (text.includes('거부')) return stream(REFUSAL)
    return text.includes('수집') ? stream(rootTurn(text)) : stream(firstTurn())
  }
  if (path.endsWith('/retry')) return stream(words('다른 모델로 다시 답합니다. 무엇을 확인할까요?'))
  const root = /^\/api\/servers\/([^/]+)\/root\/([^/]+)$/.exec(path)
  if (root) {
    const [, server, fact] = root
    const file = ROOT_FILES.find((f) => f.fact === fact)
    rootDecisions[fact] = String(body.decision)
    return json({ server, fact, path: file?.path ?? '', decision: body.decision })
  }
  if (path.endsWith('/resume') && Object.keys(rootDecisions).length) return stream(rootReport())
  if (path.endsWith('/resume')) return stream(secondTurn(body.answers as Record<string, string[]>))
  if (path === '/api/classifications') return json(classifications)
  const classification = /^\/api\/classifications\/([^/]+)(?:\/(decision|ask-again))?$/.exec(path)
  if (classification) return classify(decodeURIComponent(classification[1]), classification[2], body)
  return json({ detail: `Preview has no answer for ${path}` }, 404)
}

/** The classifications API, with the refusals the server gives (classification-admin-api.md). */
function classify(id: string, action: string | undefined, body: Record<string, unknown>): Response {
  const found = classifications.find((c) => c.advisory_id === id)
  if (!found) return json({ detail: 'No kept event holds this vulnerability, and no administrator set its answer', code: 'classification_missing' }, 404)
  if (!action) {
    const detail: ClassificationDetail = {
      ...found,
      decision: classificationDecisions[id] ?? null,
      attempts: classificationAttempts[id] ?? [],
    }
    return json(detail)
  }
  if (found.status === 'by_code' || id.startsWith('MAL-')) {
    return json({ detail: 'Code answers malicious package records: they take no decision', code: 'classification_by_code' }, 400)
  }
  if (action === 'ask-again') {
    delete classificationDecisions[id]
    delete classificationAttempts[id]
    // One that only an administrator's answer kept in the list leaves it with the answer.
    classifications = found.category
      ? classifications.map((c) => (c.advisory_id === id ? row(id, c.category ?? null, c.servers ?? [], {}) : c))
      : classifications.filter((c) => c.advisory_id !== id)
    return new Response(null, { status: 204 })
  }
  if (!found.category) return json({ detail: 'No kept event holds this vulnerability', code: 'classification_no_event' }, 404)
  if (typeof body.note === 'string' && !body.note.trim()) {
    return json({ detail: 'A decision needs an advisory ID, and a note with words if it has one' }, 400)
  }
  const decision: DecisionSummary = { triage: body.triage as DecisionSummary['triage'], decided_by: 'admin', at: new Date().toISOString() }
  classificationDecisions[id] = decision
  classifications = classifications.map((c) =>
    c.advisory_id === id
      ? row(id, c.category ?? null, c.servers ?? [], { status: 'decided', triage: decision.triage, decided_by: decision.decided_by })
      : c,
  )
  return json(decision)
}

const REFUSAL: Event[] = [
  ['model_failure', { kind: 'refusal', reason: 'The model declined to answer this request.' }, 600],
  ['end', { reports: [], stop_reason: '' }],
]

function firstTurn(): Event[] {
  decided = '결정하지 않았습니다'
  return [
    ...words('telnet 포트가 열려 있으면 취약으로 판정하는 점검을 고치겠습니다. 먼저 사실 목록을 확인합니다.'),
    ...tool('list_facts'),
    ...words(
      '사실 목록에 `port.23.open`과 `port.2323.open`이 있습니다. 1판은 23번만 보았으니, 2323번도 보도록 고치고 예시로 검증합니다.',
    ),
    ...tool('write_check'),
    ...words(
      '\n\n2판을 초안으로 저장했습니다. 예시의 판정은 이렇습니다.\n\n| 예시 | 판정 |\n|---|---|\n| 2323번 포트만 열림 | **취약** |\n| 둘 다 닫힘 | 양호 |\n\n정기 판정에 넣으려면 활성화가 필요합니다. 그리고 다시 수집할 서버를 골라 주세요.',
    ),
    ['tool_start', { tool: 'request_activation' }, 400],
    [
      'activation_request',
      {
        requests: [
          { id: crypto.randomUUID(), type: 'activation', check: 'telnet_open', version: 2, source: SOURCE },
          {
            id: crypto.randomUUID(),
            type: 'question',
            header: '다시 수집',
            question: '어느 서버를 다시 수집할까요?',
            multi_select: true,
            options: [
              { label: 'web1', description: '마지막 수집 2시간 전' },
              { label: 'db1', description: '마지막 수집 3일 전' },
              { label: 'mail1', description: '마지막 수집 9일 전' },
            ],
          },
        ],
      },
      200,
    ],
    ['end', { reports: [], stop_reason: '' }],
  ]
}

const ROOT_FILES = [
  { fact: 'sshd.password_authentication', path: '/etc/ssh/sshd_config' },
  { fact: 'sudoers.nopasswd', path: '/etc/sudoers' },
]
let rootDecisions: Record<string, string> = {}

function rootTurn(text: string): Event[] {
  rootDecisions = {}
  const server = text.includes('mail1') ? 'mail1' : 'db1'
  return [
    ...words(`${server}을(를) 지금 수집합니다.`),
    ['tool_start', { tool: 'scan_server' }, 300],
    [
      'activation_request',
      { requests: [{ id: crypto.randomUUID(), type: 'root', server, files: ROOT_FILES }] },
      1200,
    ],
    ['end', { reports: [], stop_reason: '' }],
  ]
}

function rootReport(): Event[] {
  const read = ROOT_FILES.filter((f) => rootDecisions[f.fact] && rootDecisions[f.fact] !== 'deny')
  const unread = ROOT_FILES.filter((f) => !read.includes(f))
  const lines = [
    ...read.map((f) => `| \`${f.fact}\` | 읽음 |`),
    ...unread.map((f) => `| \`${f.fact}\` | **확인 불가** (root 필요) |`),
  ]
  return [
    ...tool('scan_server'),
    ...words(`수집을 마쳤습니다. root 권한이 필요한 항목은 이렇습니다.\n\n| 사실 | 결과 |\n|---|---|\n${lines.join('\n')}\n\n`),
    ...words(read.length ? '읽은 값으로 판정한 결과 새로 취약한 항목은 없습니다.' : '허용한 파일이 없어 이 항목들은 판정하지 못했습니다.'),
    ['end', { reports: [report('db1', [], unread.map((f) => [f.fact, 'root required']))], stop_reason: '' }],
  ]
}

function secondTurn(answers: Record<string, string[]> = {}): Event[] {
  const chosen = Object.values(answers).flat()
  const servers = chosen.length ? chosen.join(', ') : '고른 서버가 없어 web1'
  return [
    ...words(`telnet_open 2판은 ${decided}. ${servers}을(를) 다시 수집합니다.`),
    ...tool('scan_server'),
    ...words('\n\n수집을 마쳤습니다. 새 스냅숏에서도 web1의 2323번 포트가 열려 있어 **취약**입니다. 확인할 수 없었던 항목은 없습니다.'),
    ['end', { reports: [report('web1', [['telnet_open', 2, 'vulnerable']])], stop_reason: '' }],
  ]
}

function words(text: string): Event[] {
  return text.split(/(?<= )/).map((word) => ['text', { text: word }, 35])
}

function tool(name: string, outcome: ToolOutcome = 'done'): Event[] {
  return [
    ['tool_start', { tool: name }, 250],
    ['tool_end', { tool: name, outcome }, 900],
  ]
}

function stream(events: Event[]): Response {
  const encoder = new TextEncoder()
  const body = new ReadableStream({
    async start(controller) {
      for (const [name, data, delay = 0] of events) {
        await wait(delay)
        controller.enqueue(encoder.encode(`event: ${name}\ndata: ${JSON.stringify(data)}\n\n`))
      }
      controller.close()
    },
  })
  return new Response(body, { headers: { 'Content-Type': 'text/event-stream' } })
}

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } })
}

function wait(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}
