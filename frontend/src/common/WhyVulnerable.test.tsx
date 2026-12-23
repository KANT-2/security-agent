import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { VulnerabilityText } from '../api/client'
import { WhyVulnerable } from './WhyVulnerable'

const text = (id: string, rest: Partial<VulnerabilityText> = {}): VulnerabilityText => ({
  id, title: '', details: '', source: '', markdown: false, covers: [], left_out: 0, ...rest,
})

function show(ids: string[], known: Record<string, Partial<VulnerabilityText>>, status = 200) {
  const fetch = vi.fn(async (path: string) => {
    const asked = new URLSearchParams(path.split('?')[1]).getAll('id')
    return new Response(JSON.stringify(status === 200 ? asked.map((id) => text(id, known[id])) : { detail: 'x' }), { status })
  })
  vi.stubGlobal('fetch', fetch)
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <WhyVulnerable ids={ids} />
    </QueryClientProvider>,
  )
  return fetch
}

afterEach(() => vi.unstubAllGlobals())

it('says why in the words of the data, as text, and where they are from (AGT-02, SEC-06)', async () => {
  show(['CVE-2026-1'], { 'CVE-2026-1': { details: 'A race in <b>sshd</b> # not a heading', source: 'OSV' } })
  expect(await screen.findByText('A race in <b>sshd</b> # not a heading')).toBeInTheDocument()
  expect(document.querySelector('.why b')).toBeNull()
  expect(screen.getByText(/출처: OSV 자료/)).toBeInTheDocument()
  // Leaving goes through the page that warns (#133).
  expect(screen.getByRole('link', { name: '원문 페이지 열기' })).toHaveAttribute('href', '/go/https://nvd.nist.gov/vuln/detail/CVE-2026-1')
})

it('shows Markdown without HTML or images, and cuts what is long until asked', async () => {
  const details = `## Impact\n<img src=x onerror=alert(1)> ![x](https://evil.example/x.png)\n\n${'long '.repeat(200)}end`
  show(['GHSA-1'], { 'GHSA-1': { title: 'Log4Shell', details, markdown: true, source: 'OSV' } })
  expect(await screen.findByRole('heading', { name: 'Impact' })).toBeInTheDocument()
  expect(document.querySelector('.why img')).toBeNull()
  expect(document.body).not.toHaveTextContent('end')
  await userEvent.click(screen.getByRole('button', { name: '설명 모두 보기' }))
  expect(document.querySelector('.why')).toHaveTextContent(/long end/)
})

it('says so when the data has no words, and shows what an advisory is about', async () => {
  show(['CVE-2000-1', 'DSA-1'], {
    'DSA-1': { title: 'openssh - security update', source: 'OSV', covers: [text('CVE-2026-1', { details: 'A race', source: 'NVD' })], left_out: 4 },
  })
  const [unknown, dsa] = await screen.findAllByRole('listitem')
  expect(unknown).toHaveTextContent('받아온 자료에 설명이 없습니다.')
  expect(dsa).not.toHaveTextContent('받아온 자료에 설명이 없습니다.')
  expect(within(dsa).getByText('A race')).toBeInTheDocument()
  expect(dsa).toHaveTextContent('이 밖에 4건이 더 있습니다.')
})

it('reads hundreds a page at a time', async () => {
  const fetch = show(Array.from({ length: 200 }, (_, n) => `CVE-1-${n}`), {})
  await screen.findByText('CVE-1-0')
  expect(fetch).toHaveBeenLastCalledWith('/api/vulnerabilities?id=CVE-1-0&id=CVE-1-1&id=CVE-1-2')
  await userEvent.click(screen.getByRole('button', { name: '다음' }))
  expect(await screen.findByText('CVE-1-3')).toBeInTheDocument()
})

it('says when it cannot be read', async () => {
  show(['CVE-1-1'], {}, 503)
  expect(await screen.findByRole('alert')).toHaveTextContent('설명을 읽지 못했습니다.')
})
