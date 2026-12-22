import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import { Finder } from './Finder'

const ANSWERS: Record<string, unknown> = {
  '/api/servers': [{ name: 'web-1' }, { name: 'db-1' }],
  '/api/checks/in-use': [{ name: 'web_root', version: 1 }, { name: 'web_root', version: 2 }],
  '/api/overview': { servers: [], packages: [{ package: 'webkit', family: '' }], exploited_at: null },
}

afterEach(() => {
  vi.unstubAllGlobals()
  window.history.replaceState(null, '', '/')
})

it('finds a server, a package and a check by name, and goes to the first with Enter', async () => {
  const fetch = vi.fn(async (path: string) => new Response(JSON.stringify(ANSWERS[path])))
  vi.stubGlobal('fetch', fetch)
  const gone = vi.fn()
  render(
    <QueryClientProvider client={new QueryClient()}>
      <Finder onGone={gone} />
    </QueryClientProvider>,
  )
  // Nothing is read until someone looks for something.
  expect(fetch).not.toHaveBeenCalled()
  const box = screen.getByRole('searchbox')
  await userEvent.type(box, 'WEB')
  expect(await screen.findByRole('link', { name: 'web-1' })).toHaveAttribute('href', '#/servers/web-1')
  expect(await screen.findByRole('link', { name: 'webkit' })).toHaveAttribute('href', '#/overview/webkit')
  // Both versions of a check are on one page.
  expect(await screen.findByRole('link', { name: 'web_root' })).toHaveAttribute('href', '#/checks/web_root')
  expect(screen.queryByRole('link', { name: 'db-1' })).toBeNull()

  await userEvent.type(box, '{Enter}')
  expect(window.location.hash).toBe('#/servers/web-1')
  expect(gone).toHaveBeenCalled()
  expect(screen.queryByRole('link')).toBeNull()
})

it('says when nothing has that name', async () => {
  vi.stubGlobal('fetch', vi.fn(async (path: string) => new Response(JSON.stringify(ANSWERS[path]))))
  render(
    <QueryClientProvider client={new QueryClient()}>
      <Finder onGone={() => {}} />
    </QueryClientProvider>,
  )
  await userEvent.type(screen.getByRole('searchbox'), 'zzz')
  expect(await screen.findByText('맞는 것이 없습니다.')).toBeInTheDocument()
})
