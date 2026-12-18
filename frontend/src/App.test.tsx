import { render, screen } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'
import App from './App'

afterEach(() => window.history.replaceState(null, '', '/'))

it('shows only the warning at /go/<address>, apart from the chat', () => {
  // #133: a link in an answer leads here.
  window.history.replaceState(null, '', '/go/https://example.com/a?b=1#c')
  render(<App />)
  expect(screen.getByRole('heading', { level: 1, name: '다른 사이트로 이동합니다' })).toBeInTheDocument()
  expect(screen.getByRole('link', { name: '이동' })).toHaveAttribute('href', 'https://example.com/a?b=1#c')
  expect(screen.queryByRole('button', { name: '새 대화' })).toBeNull()
})
