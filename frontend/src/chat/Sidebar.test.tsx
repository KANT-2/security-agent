import { render, screen, within } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { Watcher } from '../test/Watcher'
import { LIST_PAGE, type ListedConversation, Sidebar } from './Sidebar'

beforeEach(() => {
  Watcher.all = []
  vi.stubGlobal('IntersectionObserver', Watcher)
})
afterEach(() => vi.unstubAllGlobals())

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
      serversOpen={false}
      failed={null}
      onNew={none}
      onServers={none}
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
