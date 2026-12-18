import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import { goLink, goTarget } from './goLink'
import { RedirectWarning } from './RedirectWarning'

afterEach(() => vi.restoreAllMocks())

it('shows where an address leads before going, and tells the site nothing of where the user came from', () => {
  // #133
  render(<RedirectWarning to="https://attacker.example/c.png?d=web1" />)
  expect(screen.getByRole('heading', { name: '다른 사이트로 이동합니다' })).toBeInTheDocument()
  expect(screen.getByText('attacker.example')).toBeInTheDocument()
  expect(screen.getByText('https://attacker.example/c.png?d=web1')).toBeInTheDocument()
  const go = screen.getByRole('link', { name: '이동' })
  expect(go).toHaveAttribute('href', 'https://attacker.example/c.png?d=web1')
  expect(go.getAttribute('rel')).toContain('noreferrer')
  expect(go).not.toHaveAttribute('target')
})

it('shows a name in other letters as the browser reads it, so a look-alike stands out', () => {
  // The о in this name is Cyrillic.
  render(<RedirectWarning to="https://gооgle.com/login" />)
  expect(screen.getByText('xn--ggle-55da.com')).toBeInTheDocument()
})

it.each(['javascript:alert(1)', 'mailto:a@example.com', 'www.example.com', 'file:///etc/passwd'])(
  'offers no way to go to %s, which is not a web address',
  (to) => {
    render(<RedirectWarning to={to} />)
    expect(screen.getByText('웹 주소가 아니어서 열지 않습니다.')).toBeInTheDocument()
    expect(screen.getByText(to)).toBeInTheDocument()
    expect(screen.queryByRole('link')).toBeNull()
  },
)

it('goes back to the conversation without going to the address', async () => {
  vi.spyOn(window.history, 'length', 'get').mockReturnValue(2)
  const back = vi.spyOn(window.history, 'back').mockImplementation(() => {})
  render(<RedirectWarning to="https://example.com" />)
  await userEvent.setup().click(screen.getByRole('button', { name: '돌아가기' }))
  expect(back).toHaveBeenCalledOnce()
})

it('keeps the address as written after /go/, with its query and fragment', () => {
  const to = 'https://example.com/a?b=1&c=2#d'
  expect(goLink(to)).toBe('/go/https://example.com/a?b=1&c=2#d')
  expect(goTarget(new URL(goLink(to), 'http://agent.test'))).toBe(to)
  expect(goTarget(new URL('/c/x', 'http://agent.test'))).toBeNull()
})
