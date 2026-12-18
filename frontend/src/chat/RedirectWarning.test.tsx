import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, it, vi } from 'vitest'
import { RedirectWarning } from './RedirectWarning'
import { redirectWarning } from './useRoute'

it('shows where an address leads before going, and tells the site nothing of where the user came from', () => {
  // #133
  render(<RedirectWarning to="https://attacker.example/c.png?d=web1" onBack={() => {}} />)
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
  render(<RedirectWarning to="https://gооgle.com/login" onBack={() => {}} />)
  expect(screen.getByText('xn--ggle-55da.com')).toBeInTheDocument()
})

it.each(['javascript:alert(1)', 'mailto:a@example.com', 'www.example.com', 'file:///etc/passwd'])(
  'offers no way to go to %s, which is not a web address',
  (to) => {
    render(<RedirectWarning to={to} onBack={() => {}} />)
    expect(screen.getByText('웹 주소가 아니어서 열지 않습니다.')).toBeInTheDocument()
    expect(screen.getByText(to)).toBeInTheDocument()
    expect(screen.queryByRole('link')).toBeNull()
  },
)

it('goes back without going to the address', async () => {
  const onBack = vi.fn()
  render(<RedirectWarning to="https://example.com" onBack={onBack} />)
  await userEvent.setup().click(screen.getByRole('button', { name: '돌아가기' }))
  expect(onBack).toHaveBeenCalledOnce()
})

it('keeps the address after #, where it reaches no server', () => {
  const href = redirectWarning('https://example.com/a?b=1&c=2#d')
  expect(href).toBe('#/redirect-warning?q=https%3A%2F%2Fexample.com%2Fa%3Fb%3D1%26c%3D2%23d')
})
