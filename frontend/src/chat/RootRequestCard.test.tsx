import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, it, vi } from 'vitest'
import type { RootRequest } from '../api/events'
import { RootRequestCard } from './RootRequestCard'

const REQUEST: RootRequest = {
  id: 'r1',
  type: 'root',
  server: 'db1',
  files: [
    { fact: 'sshd.password_authentication', path: '/etc/ssh/sshd_config' },
    { fact: 'sudoers.nopasswd', path: '/etc/sudoers' },
  ],
}

it('shows the server, each file and its fact, with the three choices for each file (SRV-05)', async () => {
  const onDecide = vi.fn(async () => {})
  render(<RootRequestCard request={REQUEST} decisions={{}} skipped={false} onDecide={onDecide} />)

  expect(screen.getByRole('heading', { level: 3 })).toHaveTextContent('db1에서 아래 파일을 root 권한으로 읽을까요?')
  const sshd = screen.getByRole('group', { name: '/etc/ssh/sshd_config' })
  expect(within(sshd).getByText('sshd.password_authentication')).toBeInTheDocument()
  expect(within(sshd).getAllByRole('button').map((button) => button.textContent)).toEqual(['이번만', '이 서버의 이 파일은 계속', '거부'])

  await userEvent.click(within(screen.getByRole('group', { name: '/etc/sudoers' })).getByRole('button', { name: '거부' }))
  expect(onDecide).toHaveBeenCalledWith('sudoers.nopasswd', 'deny')
})

it('keeps only the outcome of a decided file, and tells what a skipped one means', () => {
  const { rerender } = render(<RootRequestCard request={REQUEST} decisions={{ 'sshd.password_authentication': 'always' }} skipped={false} onDecide={async () => {}} />)
  const sshd = screen.getByRole('group', { name: '/etc/ssh/sshd_config' })
  expect(within(sshd).queryByRole('button')).toBeNull()
  expect(sshd).toHaveTextContent('이 서버의 이 파일은 정기 점검에서도 계속 읽습니다.')
  expect(within(screen.getByRole('group', { name: '/etc/sudoers' })).getAllByRole('button')).toHaveLength(3)

  rerender(<RootRequestCard request={REQUEST} decisions={{ 'sshd.password_authentication': 'always' }} skipped onDecide={async () => {}} />)
  expect(screen.getByRole('group', { name: '/etc/sudoers' })).toHaveTextContent('정하지 않아 이번에는 읽지 않습니다.')
})

it('keeps the choices when the decision cannot be saved', async () => {
  const onDecide = vi.fn(async () => Promise.reject(new Error('Unknown server')))
  render(<RootRequestCard request={REQUEST} decisions={{}} skipped={false} onDecide={onDecide} />)
  const sshd = screen.getByRole('group', { name: '/etc/ssh/sshd_config' })

  await userEvent.click(within(sshd).getByRole('button', { name: '이번만' }))
  expect(await within(sshd).findByRole('alert')).toHaveTextContent('결정을 저장하지 못했습니다. 처리하는 동안 문제가 생겼습니다.자세히Unknown server')
  expect(within(sshd).getByRole('button', { name: '이번만' })).toBeEnabled()
})

it('shows names from the server as text (SEC-06)', () => {
  const request: RootRequest = { ...REQUEST, server: '<i>db1</i>', files: [{ fact: '<b>x</b>', path: '<img src=x onerror=alert(1)>' }] }
  render(<RootRequestCard request={request} decisions={{}} skipped={false} onDecide={async () => {}} />)
  expect(screen.getByText('<i>db1</i>', { selector: 'code' })).toBeInTheDocument()
  expect(screen.getByText('<img src=x onerror=alert(1)>', { selector: 'code' })).toBeInTheDocument()
  expect(document.querySelector('article i, article b, article img')).toBeNull()
})
