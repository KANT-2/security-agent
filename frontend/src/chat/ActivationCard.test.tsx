import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { ActivationRequest } from '../api/events'
import { ActivationCard } from './ActivationCard'

afterEach(() => vi.unstubAllGlobals())

const SEEN = {
  result: { server: 'web1', check: 'telnet', status: 'ok', detail: '', unknown: null, version: 4 },
  applies: true,
  collected_at: '2026-12-21T05:06:00Z',
  tried_at: '2026-12-21T06:00:00Z',
}

interface World {
  servers?: string[]
  /** What administrators saw so far. None yet if empty. */
  trials?: object[]
  /** Whether one of an administrator's is still needed. By default, when there is none at all. */
  needed?: boolean
  /** What a run on a server answers. One with a `tried_at` is kept. */
  run?: object
}

/** A fake server: a check, the servers, and what administrators saw of the check. */
function answer(detail: Response, { servers = ['web1'], trials = [SEEN], needed, run }: World = {}) {
  const kept = [...trials]
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    if (path === '/api/servers') return new Response(JSON.stringify(servers.map((name) => ({ name }))))
    if (path.endsWith('/trials')) return new Response(JSON.stringify({ needed: needed ?? kept.length === 0, trials: kept }))
    if (path.endsWith('/try') && init?.method === 'POST') {
      if ((run as { tried_at?: string }).tried_at) kept.push(run!)
      return new Response(JSON.stringify(run))
    }
    return detail
  })
  vi.stubGlobal('fetch', fetch)
  return fetch
}

it('shows names the model wrote as text, even inside a translated sentence (SEC-06)', async () => {
  const request: ActivationRequest = {
    id: 'a1',
    type: 'activation',
    check: '<strong>bold</strong>',
    version: 2,
    source: 'port 23 is open',
  }
  const detail = { name: request.check, version: 2, author: 'model', activation: 'draft', source: request.source, replaces: null, advisories: [], unusual_characters: [], examples: [] }
  answer(new Response(JSON.stringify(detail)), { servers: ['<i>web1</i>'] })
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ActivationCard request={request} decision="pending" onDecide={async () => {}} />
    </QueryClientProvider>,
  )

  const title = screen.getByRole('heading', { level: 3 })
  expect(title).toHaveTextContent('점검 <strong>bold</strong> 2버전을 적용할까요?')
  expect(title.querySelector('code')).toHaveTextContent('<strong>bold</strong>')
  expect(await screen.findByRole('button', { name: '<i>web1</i>에 적용' })).toBeInTheDocument()
  expect(document.querySelector('article strong, article i')).toBeNull()
})

it('shows permission bits in octal, as people read them', async () => {
  const request: ActivationRequest = { id: 'a1', type: 'activation', check: 'shadow', version: 1, source: 'mode' }
  const examples = [{ expected: 'vulnerable', facts: { 'shadow.mode': 0o644, 'sshd.port': 644 }, packages: [], octal: ['shadow.mode'] }]
  const detail = { name: 'shadow', version: 1, author: 'model', activation: 'draft', source: 'mode', replaces: null, advisories: [], unusual_characters: [], examples }
  answer(new Response(JSON.stringify(detail)))
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ActivationCard request={request} decision="pending" onDecide={async () => {}} />
    </QueryClientProvider>,
  )
  expect(await screen.findByText('0o644')).toBeInTheDocument()
  expect(screen.getByText('644')).toBeInTheDocument()
})

function show(detail: object | Response, world: World = {}, source = 'fact("telnet.open")') {
  const request: ActivationRequest = { id: 'a1', type: 'activation', check: 'telnet', version: 4, source }
  const whole = { name: 'telnet', version: 4, author: 'model', activation: 'draft', source, replaces: null, advisories: [], unusual_characters: [], examples: [] }
  const fetch = answer(detail instanceof Response ? detail : new Response(JSON.stringify({ ...whole, ...detail })), world)
  const onDecide = vi.fn(async () => {})
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ActivationCard request={request} decision="pending" onDecide={onDecide} />
    </QueryClientProvider>,
  )
  return { fetch, onDecide }
}

it('compares with the version in use, and says where it is used (SRV-04)', async () => {
  show({ replaces: { version: 1, source: 'fact("telnet.port_open")', advisories: [], servers: ['db1', 'web1'] } })
  expect(await screen.findByText('db1, web1에 적용 중인 1버전에서 바뀐 점')).toBeInTheDocument()
  expect(screen.getByText('fact("telnet.port_open")').closest('.line')).toHaveClass('line-removed')
  expect(screen.getByText('fact("telnet.open")').closest('.line')).toHaveClass('line-added')
})

it('shows the whole source when no version is in use, though older ones exist', async () => {
  show({})
  expect(await screen.findByText('적용 중인 이전 버전이 없습니다')).toBeInTheDocument()
  expect(document.querySelector('.line-added, .line-removed')).toBeNull()
})

it('says only what was done: verified on examples, not on a server', async () => {
  show({})
  expect(await screen.findByText(/에이전트가 만든 예시로만 검증했습니다/)).toBeInTheDocument()
  expect(screen.queryByText(/시험 판정/)).toBeNull()
})

it('names characters that may pass for others, with their lines', async () => {
  const letter = { character: '\u0430', code: 'U+0430', name: 'CYRILLIC SMALL LETTER A' }
  show({ unusual_characters: Array.from({ length: 10 }, (_, i) => ({ ...letter, line: i + 1 })) })
  const note = (await screen.findByText(/영문 키보드에 없는 글자/)).closest('div')!
  const items = within(note).getAllByRole('listitem')
  expect(items).toHaveLength(8)
  expect(items[1]).toHaveTextContent('2번째 줄 \u0430 (U+0430 CYRILLIC SMALL LETTER A)')
  expect(screen.getByText('그 밖에 2개')).toBeInTheDocument()
})

it('says that a check runs only where one of its vulnerabilities is found (CHK-03)', async () => {
  show({ advisories: ['CVE-2024-1086', 'CVE-2024-6387'] })
  const only = await screen.findByText(/나온 서버에서만 점검합니다/)
  expect(only).toHaveTextContent('취약점 대조에서 다음 취약점이 나온 서버에서만 점검합니다: CVE-2024-1086, CVE-2024-6387')
  expect(screen.queryByText(/취약점 번호가 없어/)).toBeNull()
})

it('says that a check without vulnerabilities runs on patched servers too, unlike the version in use', async () => {
  show({ replaces: { version: 1, source: 'fact("telnet.open")', advisories: ['CVE-2024-6387'], servers: ['web1'] } })
  expect(await screen.findByText('취약점 번호가 없어, 적용한 서버에서 설치된 버전과 상관없이 늘 점검합니다.')).toBeInTheDocument()
  expect(screen.getByText(/^적용 중인 1버전:/)).toHaveTextContent('나온 서버에서만 점검합니다: CVE-2024-6387')
})

it('does not repeat where it runs when the version in use runs there too', async () => {
  show({
    advisories: ['CVE-2024-6387'],
    replaces: { version: 1, source: 'x', advisories: ['CVE-2024-6387'], servers: ['web1'] },
  })
  expect(await screen.findByText(/나온 서버에서만 점검합니다/)).toBeInTheDocument()
  expect(screen.queryByText(/^적용 중인 1버전:/)).toBeNull()
})

it('cannot be applied until the comparison and the examples are on the screen', async () => {
  show(new Response(JSON.stringify({ detail: 'No such version of the check' }), { status: 400 }))
  expect(screen.getByRole('button', { name: '모든 서버에 적용' })).toBeDisabled()
  expect(await screen.findByText(/점검 정보를 읽지 못해 아직 적용할 수 없습니다/)).toBeInTheDocument()
  expect(screen.getByRole('button', { name: '모든 서버에 적용' })).toBeDisabled()
  expect(await screen.findByRole('button', { name: 'web1에 적용' })).toBeDisabled()
  expect(screen.getByRole('button', { name: 'Dismiss' })).toBeEnabled()
})

it('cannot be applied until its verdict on a server is seen (SRV-04)', async () => {
  const run = { ...SEEN, result: { ...SEEN.result, server: 'db1', status: 'vulnerable' } }
  const { fetch, onDecide } = show({}, { servers: ['db1', 'web1'], trials: [], run })
  const user = userEvent.setup()
  expect(await screen.findByText('하나 이상의 서버에서 직접 돌려 본 뒤에 적용할 수 있습니다.')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: '모든 서버에 적용' })).toBeDisabled()
  // Nothing is chosen for the administrator, who picks the server.
  expect(screen.queryByRole('button', { name: /^(db1|web1)에 적용$/ })).toBeNull()
  expect(screen.getByRole('button', { name: '돌려 보기' })).toBeDisabled()

  await user.selectOptions(screen.getByLabelText('서버'), 'db1')
  await user.click(screen.getByRole('button', { name: '돌려 보기' }))
  const seen = (await screen.findByText('취약')).closest('li')!
  expect(seen).toHaveTextContent(/^db1 취약 12\. 21\. .*에 수집$/)
  expect(JSON.parse(fetch.mock.calls.find(([path]) => path === '/api/checks/telnet/4/try')![1]!.body as string)).toEqual({ server: 'db1' })
  expect(screen.queryByText(/직접 돌려 본 뒤에 적용할 수 있습니다/)).toBeNull()

  // Seen on one, it may be applied to another.
  await user.selectOptions(screen.getByLabelText('서버'), 'web1')
  await user.click(screen.getByRole('button', { name: 'web1에 적용' }))
  expect(onDecide).toHaveBeenCalledWith({ kind: 'server', server: 'web1' })
})

it('shows what code ran, which does not open the activation (AGT-05)', async () => {
  show({}, { trials: [{ ...SEEN, by_code: true }], needed: true })
  const seen = (await screen.findByText('양호')).closest('li')!
  expect(seen).toHaveTextContent('점검을 자동으로 쓸 때 코드가 한 번 돌려 본 판정입니다.')
  expect(screen.getByText(/직접 돌려 본 뒤에 적용할 수 있습니다/)).toBeInTheDocument()
  expect(screen.getByRole('button', { name: '모든 서버에 적용' })).toBeDisabled()
})

it('says when a run judged nothing, or the check would not run on the server', async () => {
  const unknown = { subject: 'snapshot', reason: 'not collected', detail: '' }
  const run = { result: { ...SEEN.result, status: 'unknown', unknown }, applies: true, collected_at: null, tried_at: null }
  show({}, { trials: [], run })
  await userEvent.click(await screen.findByRole('button', { name: '돌려 보기' }))
  expect(await screen.findByText(/판정을 본 것으로 치지 않습니다/)).toBeInTheDocument()
  expect(screen.getByText(/snapshot: 수집하지 않음/)).toBeInTheDocument()
  expect(screen.getByRole('button', { name: '모든 서버에 적용' })).toBeDisabled()
})

it('says that the check would not run on a server without its vulnerability (CHK-03)', async () => {
  show({ advisories: ['CVE-2024-6387'] }, { trials: [{ ...SEEN, applies: false }] })
  expect(await screen.findByText(/적용해도 나올 때까지 이 서버에서는 점검하지 않습니다/)).toBeInTheDocument()
  expect(screen.getByRole('button', { name: '모든 서버에 적용' })).toBeEnabled()
})

it('writes hidden characters in examples as their codes (SEC-06)', async () => {
  show({ examples: [{ expected: 'ok', facts: { banner: 'a\u202eb' }, packages: ['Debian:12/x\u200b 1'], octal: [] }] })
  expect(await screen.findByText('"a\\u{202e}b"')).toBeInTheDocument()
  expect(screen.getByText('Debian:12/x\\u{200b} 1')).toBeInTheDocument()
})
