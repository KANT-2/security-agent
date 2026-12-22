import { act, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { AgentTurnView } from './AgentTurnView'
import type { AgentTurn, Part } from './conversation'

const NOW = new Date('2026-12-22T01:00:00Z').getTime()

beforeEach(() => {
  vi.useFakeTimers()
  vi.setSystemTime(NOW)
})
afterEach(() => vi.useRealTimers())

function turn(parts: Part[]): AgentTurn {
  return { kind: 'agent', id: 'a', parts, reports: [], error: null, heardAt: NOW }
}

function wait(seconds: number) {
  act(() => vi.advanceTimersByTime(seconds * 1000))
}

it('counts the seconds of a tool that takes long, and tells what it does', () => {
  const running: Part = { kind: 'tool', tool: 'scan_server', state: 'running', startedAt: NOW }
  const { rerender } = render(<AgentTurnView turn={turn([running])} writing />)
  const step = screen.getByRole('listitem')
  expect(step).not.toHaveTextContent('초')
  wait(23)
  expect(step).toHaveTextContent('23초')
  expect(step).toHaveTextContent('서버에 접속해 패키지와 설정을 읽고')
  // Not read out every second.
  expect(screen.getByText('23초')).toHaveAttribute('aria-hidden', 'true')
  wait(102)
  expect(step).toHaveTextContent('2분 5초')

  rerender(<AgentTurnView turn={turn([{ ...running, state: 'done', seconds: 125 }])} writing={false} />)
  expect(screen.getByRole('listitem')).toHaveTextContent('2분 5초')
  expect(screen.queryByText(/서버에 접속해/)).toBeNull()
})

it('tells that the agent still works when it was quiet between tools or after its text', () => {
  const done: Part = { kind: 'tool', tool: 'list_servers', state: 'done', seconds: 0 }
  const { rerender } = render(<AgentTurnView turn={turn([done])} writing />)
  expect(screen.getByText(/답을 준비하고 있습니다/)).toBeInTheDocument()
  wait(8)
  expect(screen.getByText('8초')).toBeInTheDocument()

  rerender(<AgentTurnView turn={{ ...turn([{ kind: 'text', text: 'Now a check.' }]), heardAt: Date.now() }} writing />)
  expect(screen.queryByText(/답을 준비하고 있습니다/)).toBeNull()
  wait(4)
  expect(screen.getByText(/답을 준비하고 있습니다/)).toHaveTextContent('4초')
})

it("shows the model's thinking while it is written, as no verdict, and folds it once the answer comes", () => {
  const thought: Part = { kind: 'thinking', text: 'web1 <b>first</b>' }
  const { rerender } = render(<AgentTurnView turn={turn([thought])} writing />)
  const shown = screen.getByRole('group')
  expect(shown).toHaveAttribute('open')
  expect(shown).toHaveTextContent('판정이 아니며')
  // Never read as HTML (SEC-06).
  expect(shown.querySelector('b')).toBeNull()

  rerender(<AgentTurnView turn={turn([thought, { kind: 'text', text: 'Done' }])} writing />)
  expect(screen.getByRole('group')).not.toHaveAttribute('open')
})
