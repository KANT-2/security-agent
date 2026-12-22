// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, it, vi } from 'vitest'
import { ApiError } from '../api/client'
import { failureWords } from './failureWords'
import { Problem } from './Problem'

it('says what and why, and keeps the words of the server and the number of a proxy apart', () => {
  const { rerender } = render(<Problem title="읽지 못했습니다." error={new ApiError(502, '지금 응답하지 못합니다.', { explained: true })} />)
  expect(screen.getByRole('alert')).toHaveTextContent('읽지 못했습니다. 지금 응답하지 못합니다.자세히HTTP 502')
  expect(screen.getByText('HTTP 502').closest('details')).not.toHaveAttribute('open')
  // Without words of the page, the server's own are shown at once.
  rerender(<Problem title="읽지 못했습니다." error={new ApiError(400, 'Something new')} />)
  expect(screen.getByText('HTTP 400: Something new').closest('details')).toHaveAttribute('open')
  rerender(<Problem title="암호가 다릅니다." />)
  expect(screen.getByRole('alert')).toHaveTextContent(/^암호가 다릅니다\.$/)
  expect(screen.queryByRole('button')).toBeNull()
})

it('offers to read again what someone else changed, and to do again what can be', async () => {
  const user = userEvent.setup()
  const client = new QueryClient()
  const read = vi.spyOn(client, 'invalidateQueries')
  const gone = new ApiError(404, '그런 사용자가 없습니다.', { explained: true, code: 'user_missing' })
  const retry = vi.fn()
  const { rerender } = render(<Problem title="처리하지 못했습니다." error={gone} />, {
    wrapper: ({ children }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>,
  })
  await user.click(screen.getByRole('button', { name: '새로 읽기' }))
  expect(read).toHaveBeenCalledOnce()
  rerender(<Problem title="처리하지 못했습니다." error={gone} onRetry={retry} />)
  await user.click(screen.getByRole('button', { name: '다시 시도' }))
  expect(retry).toHaveBeenCalledOnce()
})

it('tells why a scan stopped in words, and names a type it has none for', () => {
  expect(failureWords('DatabaseError')).toBe('데이터베이스에 연결하지 못했습니다.')
  expect(failureWords('OSError')).toBe('알 수 없는 오류가 났습니다 (OSError).')
})
