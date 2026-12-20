import { render, screen } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { Watcher } from '../test/Watcher'
import type { Item, Thread } from './conversation'
import { PAGE, ThreadView } from './ThreadView'

beforeEach(() => {
  Watcher.all = []
  vi.stubGlobal('IntersectionObserver', Watcher)
})
afterEach(() => vi.unstubAllGlobals())

/** A conversation of `turns` questions, each with its answer. */
function conversation(turns: number): Thread {
  const items: Item[] = Array.from({ length: turns }, (_, i): Item[] => [
    { kind: 'user', id: `u${i}`, text: `Question ${i}` },
    { kind: 'agent', id: `a${i}`, parts: [{ kind: 'text', text: `Answer ${i}` }], reports: [], error: null },
  ]).flat()
  return { id: 'long', title: 'Long', items, busy: false, failure: null, missing: null, loaded: true }
}

function show(thread: Thread) {
  const props = { canRetry: true, onRetry: () => {}, onDecide: async () => {}, onDecideRoot: async () => {}, onAnswer: () => {}, onSkip: () => {} }
  const view = render(
    <div className="scroll">
      <ThreadView thread={thread} {...props} />
    </div>,
  )
  return (next: Thread) =>
    view.rerender(
      <div className="scroll">
        <ThreadView thread={next} {...props} />
      </div>,
    )
}

it('shows the latest messages of a long conversation, and earlier ones as the user scrolls up', () => {
  const thread = conversation(50)
  show(thread)
  const firstShown = 50 - PAGE / 2
  expect(screen.getByText(`Question ${firstShown}`)).toBeInTheDocument()
  expect(screen.queryByText(`Question ${firstShown - 1}`)).toBeNull()
  // No button to press: scrolling is enough.
  expect(screen.queryAllByRole('button').filter((button) => button.getAttribute('aria-label') !== '답 복사')).toEqual([])

  Watcher.active()?.reach()
  expect(screen.getByText(`Question ${firstShown - PAGE / 2}`)).toBeInTheDocument()
  expect(screen.queryByText(`Question ${firstShown - PAGE / 2 - 1}`)).toBeNull()

  Watcher.active()?.reach()
  expect(screen.getByText('Question 0')).toBeInTheDocument()
  // Everything is shown: nothing is left to watch for.
  expect(Watcher.active()).toBeUndefined()
})

it('keeps the earlier messages on screen when new ones come in', () => {
  const thread = conversation(50)
  const update = show(thread)
  const firstShown = 50 - PAGE / 2
  update({ ...thread, items: [...thread.items, { kind: 'user', id: 'new', text: 'One more' }] })
  expect(screen.getByText('One more')).toBeInTheDocument()
  expect(screen.getByText(`Question ${firstShown}`)).toBeInTheDocument()
})

it('lets the earlier messages go when the user sends one, having scrolled far up (WEB-01)', () => {
  const thread = conversation(100)
  const update = show(thread)
  for (let i = 0; i < 3; i++) Watcher.active()?.reach()
  expect(screen.getByText('Question 20')).toBeInTheDocument()

  const pending: Item = { kind: 'agent', id: 'answer', parts: [], reports: [], error: null }
  update({ ...thread, items: [...thread.items, { kind: 'user', id: 'new', text: 'One more' }, pending] })
  expect(screen.getByText('One more')).toBeInTheDocument()
  expect(screen.queryByText('Question 20')).toBeNull()
  expect(screen.queryByText('Question 80')).toBeNull()
  expect(screen.getByText('Question 81')).toBeInTheDocument()

  // Scrolling up shows them again.
  Watcher.active()?.reach()
  expect(screen.getByText('Question 61')).toBeInTheDocument()
})

it('shows a short conversation whole', () => {
  show(conversation(3))
  expect(screen.getByText('Question 0')).toBeInTheDocument()
  expect(Watcher.active()).toBeUndefined()
})
