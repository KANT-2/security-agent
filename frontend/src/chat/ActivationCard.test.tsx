import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import type { ActivationRequest } from '../api/events'
import { ActivationCard } from './ActivationCard'

afterEach(() => vi.unstubAllGlobals())

it('shows names the model wrote as text, even inside a translated sentence (SEC-06)', async () => {
  const request: ActivationRequest = {
    id: 'a1',
    type: 'activation',
    check: '<strong>bold</strong>',
    version: 2,
    source: 'port 23 is open',
    server: '<i>web1</i>',
  }
  const detail = { name: request.check, version: 2, author: 'model', activation: 'draft', source: request.source, replaces: null, advisories: [], unusual_characters: [], examples: [] }
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(detail))))
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ActivationCard request={request} decision="pending" onDecide={async () => {}} />
    </QueryClientProvider>,
  )

  const title = screen.getByRole('heading', { level: 3 })
  expect(title).toHaveTextContent('점검 <strong>bold</strong> 2판을 적용할까요?')
  expect(title.querySelector('code')).toHaveTextContent('<strong>bold</strong>')
  expect(screen.getByRole('button', { name: '<i>web1</i>에 적용' })).toBeInTheDocument()
  expect(document.querySelector('article strong, article i')).toBeNull()
})

it('shows permission bits in octal, as people read them', async () => {
  const request: ActivationRequest = { id: 'a1', type: 'activation', check: 'shadow', version: 1, source: 'mode', server: 'web1' }
  const examples = [{ expected: 'vulnerable', facts: { 'shadow.mode': 0o644, 'sshd.port': 644 }, packages: [], octal: ['shadow.mode'] }]
  const detail = { name: 'shadow', version: 1, author: 'model', activation: 'draft', source: 'mode', replaces: null, advisories: [], unusual_characters: [], examples }
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(detail))))
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ActivationCard request={request} decision="pending" onDecide={async () => {}} />
    </QueryClientProvider>,
  )
  expect(await screen.findByText('0o644')).toBeInTheDocument()
  expect(screen.getByText('644')).toBeInTheDocument()
})

function show(detail: object | Response, source = 'fact("telnet.open")') {
  const request: ActivationRequest = { id: 'a1', type: 'activation', check: 'telnet', version: 4, source, server: 'web1' }
  const whole = { name: 'telnet', version: 4, author: 'model', activation: 'draft', source, replaces: null, advisories: [], unusual_characters: [], examples: [] }
  vi.stubGlobal('fetch', vi.fn(async () => (detail instanceof Response ? detail : new Response(JSON.stringify({ ...whole, ...detail })))))
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ActivationCard request={request} decision="pending" onDecide={async () => {}} />
    </QueryClientProvider>,
  )
}

it('compares with the version in use, and says where it is used (SRV-04)', async () => {
  show({ replaces: { version: 1, source: 'fact("telnet.port_open")', advisories: [], servers: ['db1', 'web1'] } })
  expect(await screen.findByText('db1, web1에 적용 중인 1판에서 바뀐 점')).toBeInTheDocument()
  expect(screen.getByText('fact("telnet.port_open")').closest('.line')).toHaveClass('line-removed')
  expect(screen.getByText('fact("telnet.open")').closest('.line')).toHaveClass('line-added')
})

it('shows the whole source when no version is in use, though older ones exist', async () => {
  show({})
  expect(await screen.findByText('적용 중인 이전 판이 없습니다')).toBeInTheDocument()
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
  const items = await screen.findAllByRole('listitem')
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
  expect(screen.getByText(/^적용 중인 1판:/)).toHaveTextContent('나온 서버에서만 점검합니다: CVE-2024-6387')
})

it('does not repeat where it runs when the version in use runs there too', async () => {
  show({
    advisories: ['CVE-2024-6387'],
    replaces: { version: 1, source: 'x', advisories: ['CVE-2024-6387'], servers: ['web1'] },
  })
  expect(await screen.findByText(/나온 서버에서만 점검합니다/)).toBeInTheDocument()
  expect(screen.queryByText(/^적용 중인 1판:/)).toBeNull()
})

it('cannot be applied until the comparison and the examples are on the screen', async () => {
  show(new Response(JSON.stringify({ detail: 'No such version of the check' }), { status: 400 }))
  expect(screen.getByRole('button', { name: '모든 서버에 적용' })).toBeDisabled()
  expect(await screen.findByText(/점검 정보를 읽지 못해 아직 적용할 수 없습니다/)).toBeInTheDocument()
  expect(screen.getByRole('button', { name: '모든 서버에 적용' })).toBeDisabled()
  expect(screen.getByRole('button', { name: 'web1에 적용' })).toBeDisabled()
  expect(screen.getByRole('button', { name: 'Dismiss' })).toBeEnabled()
})

it('writes hidden characters in examples as their codes (SEC-06)', async () => {
  show({ examples: [{ expected: 'ok', facts: { banner: 'a\u202eb' }, packages: ['Debian:12/x\u200b 1'], octal: [] }] })
  expect(await screen.findByText('"a\\u{202e}b"')).toBeInTheDocument()
  expect(screen.getByText('Debian:12/x\\u{200b} 1')).toBeInTheDocument()
})
