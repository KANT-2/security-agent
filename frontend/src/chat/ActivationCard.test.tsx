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
  const detail = { name: request.check, version: 2, author: 'model', activation: 'draft', source: request.source, previous_source: null, examples: [] }
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(detail))))
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ActivationCard request={request} decision="pending" onDecide={async () => {}} />
    </QueryClientProvider>,
  )

  const title = screen.getByRole('heading', { level: 3 })
  expect(title).toHaveTextContent('점검 <strong>bold</strong> 2판을 적용할까요?')
  expect(title.querySelector('code')).toHaveTextContent('<strong>bold</strong>')
  expect(screen.getByText('<i>web1</i>', { selector: 'code' })).toBeInTheDocument()
  expect(document.querySelector('article strong, article i')).toBeNull()
})

it('shows permission bits in octal, as people read them', async () => {
  const request: ActivationRequest = { id: 'a1', type: 'activation', check: 'shadow', version: 1, source: 'mode', server: 'web1' }
  const examples = [{ expected: 'vulnerable', facts: { 'shadow.mode': 0o644, 'sshd.port': 644 }, packages: [], octal: ['shadow.mode'] }]
  const detail = { name: 'shadow', version: 1, author: 'model', activation: 'draft', source: 'mode', previous_source: null, examples }
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(detail))))
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ActivationCard request={request} decision="pending" onDecide={async () => {}} />
    </QueryClientProvider>,
  )
  expect(await screen.findByText('0o644')).toBeInTheDocument()
  expect(screen.getByText('644')).toBeInTheDocument()
})
