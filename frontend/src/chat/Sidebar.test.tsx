import { render, screen, within } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { Watcher } from '../test/Watcher'
import { LIST_PAGE, type ListedConversation, Sidebar } from './Sidebar'

beforeEach(() => {
  Watcher.all = []
  vi.stubGlobal('IntersectionObserver', Watcher)
})
afterEach(() => vi.unstubAllGlobals())

it('shows a list error without saying that the conversations are empty', () => {
  const none = () => {}
  render(
    <Sidebar
      conversations={[]}
      current={null}
      page={null}
      onPage={none}
      failed={new Error('Unreadable')}
      onNew={none}
      onOpen={none}
      onDelete={none}
      onClose={none}
    />,
  )
  const list = within(screen.getByRole('navigation', { name: '대화 목록' }))
  expect(list.getByText('대화 목록을 읽지 못했습니다.')).toBeInTheDocument()
  expect(list.getAllByRole('paragraph')).toHaveLength(1)
})

it('shows the newest conversations of a long list, and older ones as the user scrolls down', () => {
  const now = Date.now()
  const conversations: ListedConversation[] = Array.from({ length: LIST_PAGE * 2 + 50 }, (_, i) => ({
    id: `c${i}`,
    title: `Conversation ${i}`,
    updated: new Date(now - i * 60_000),
    busy: false,
  }))
  const none = () => {}
  render(
    <Sidebar
      conversations={conversations}
      current={null}
      page={null}
      onPage={none}
      failed={null}
      onNew={none}
      onOpen={none}
      onDelete={none}
      onClose={none}
    />,
  )
  const links = () => within(screen.getByRole('navigation', { name: '대화 목록' })).getAllByRole('link')
  expect(links()).toHaveLength(LIST_PAGE)

  Watcher.active()?.reach()
  expect(links()).toHaveLength(LIST_PAGE * 2)
  Watcher.active()?.reach()
  expect(links()).toHaveLength(LIST_PAGE * 2 + 50)
  expect(screen.getByRole('link', { name: `Conversation ${LIST_PAGE * 2 + 49}` })).toBeInTheDocument()
  expect(Watcher.active()).toBeUndefined()
})

it('lists the pages of administrators only for them, with what waits, and marks the open one (WEB-01)', () => {
  const none = () => {}
  const props = { conversations: [], current: null, onPage: none, failed: null, onNew: none, onOpen: none, onDelete: none, onClose: none }
  const { rerender } = render(<Sidebar {...props} page="settings" />)
  expect(screen.queryByRole('button', { name: '새 취약점 검토' })).toBeNull()
  expect(screen.getByRole('button', { name: '설정' })).toHaveAttribute('aria-current', 'page')

  rerender(<Sidebar {...props} admin page="classifications" waiting={{ checks: 3 }} recent={['web1']} />)
  expect(screen.getByRole('button', { name: '새 취약점 검토' })).toHaveAttribute('aria-current', 'page')
  expect(screen.getByRole('button', { name: /^점검 규칙 ?3건 대기$/ })).not.toHaveAttribute('aria-current')
  expect(screen.getByRole('link', { name: 'web1' })).toHaveAttribute('href', '#/servers/web1')
})
