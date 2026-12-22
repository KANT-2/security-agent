import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import type { CollectedView } from '../api/client'
import { CollectedValues } from './CollectedValues'

afterEach(() => vi.unstubAllGlobals())

function show(view: CollectedView) {
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(view))))
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <CollectedValues server="web1" />
    </QueryClientProvider>,
  )
}

it('shows each value, and why the others are not there (CHK-06, CHK-04)', async () => {
  show({
    collected_at: '2026-12-22T01:00:00Z',
    system: 'Debian 12',
    kernel: '6.1.0',
    packages: { 'Debian:12': 412, npm: 3 },
    facts: [
      { name: 'etc.shadow.mode', about: 'Permissions', root: false, octal: true, value: 416, missing: null, detail: '' },
      { name: 'telnet.running', about: '', root: false, octal: false, value: false, missing: null, detail: '' },
      { name: 'ssh.banner', about: '', root: false, octal: false, value: 'a\u202eb<b>', missing: null, detail: '' },
      { name: 'sshd.max_auth_tries', about: '', root: true, octal: false, value: null, missing: 'root required', detail: 'no rule' },
    ],
  })
  expect(await screen.findByRole('heading', { name: '읽지 못한 항목 1개' })).toBeInTheDocument()
  expect(screen.getByRole('heading', { name: '읽은 항목 3개' })).toBeInTheDocument()
  expect(screen.getByText('0o640')).toBeInTheDocument()
  expect(screen.getByText('false')).toBeInTheDocument()
  // Text of the server: hidden characters are written out, and nothing is HTML (SEC-06).
  expect(screen.getByText('"a\\u{202e}b<b>"')).toBeInTheDocument()
  expect(screen.getByText('root 필요')).toBeInTheDocument()
  expect(screen.getByText('no rule')).toBeInTheDocument()
  expect(screen.getByText('Debian:12').parentElement).toHaveTextContent('412개')
})

it('says so when nothing was ever collected', async () => {
  show({ collected_at: null, system: null, kernel: null, packages: {}, facts: [] })
  expect(await screen.findByText(/아직 수집한 적이 없습니다/)).toBeInTheDocument()
  expect(screen.queryByRole('heading', { name: /읽은 항목/ })).not.toBeInTheDocument()
})
