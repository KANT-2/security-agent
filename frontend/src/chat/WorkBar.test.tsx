import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import { WorkBar } from './WorkBar'

const PATH = '/api/servers/web1/work-account'

function show(user: string | null) {
  let unlocked = false
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    if (path === `${PATH}/unlock`) {
      if (JSON.parse(String(init?.body)).passphrase !== 'a long passphrase') {
        return new Response(JSON.stringify({ detail: 'wrong', code: 'work_passphrase_wrong' }), { status: 400 })
      }
      unlocked = true
    }
    if (path === `${PATH}/lock`) unlocked = false
    return new Response(JSON.stringify({ user, authorized_key: null, unlocked }))
  })
  vi.stubGlobal('fetch', fetch)
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <WorkBar server="web1" />
    </QueryClientProvider>,
  )
}

afterEach(() => vi.unstubAllGlobals())

it('opens the key with its passphrase, which leaves the page, and locks it again (REM-01)', async () => {
  show('fixer')
  const user = userEvent.setup()
  const field = await screen.findByLabelText('작업 계정의 키 암호')
  await user.type(field, 'not this one')
  await user.click(screen.getByRole('button', { name: '키 열기' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('암호가 맞지 않습니다.')
  expect(field).toHaveValue('')

  await user.type(field, 'a long passphrase')
  await user.click(screen.getByRole('button', { name: '키 열기' }))
  expect(await screen.findByRole('status')).toHaveTextContent('키가 열려 있습니다.')
  expect(screen.queryByLabelText('작업 계정의 키 암호')).toBeNull()
  await user.click(screen.getByRole('button', { name: '잠그기' }))
  expect(await screen.findByLabelText('작업 계정의 키 암호')).toHaveValue('')
})

it('says so when the server has no work account any more', async () => {
  show(null)
  expect(await screen.findByText(/작업 계정이 없어 명령을 실행할 수 없습니다/)).toBeInTheDocument()
})
