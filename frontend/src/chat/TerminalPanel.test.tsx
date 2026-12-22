import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { TerminalPanel } from './TerminalPanel'
import { askConfirm } from '../common/askConfirm'

vi.mock('../common/askConfirm', () => ({ askConfirm: vi.fn(async () => true) }))

/** What stands for xterm.js, which draws on a real browser's page only. */
const xterm = vi.hoisted(() => ({
  written: [] as string[],
  type: (() => {}) as (text: string) => void,
  options: {} as Record<string, unknown>,
  disposed: 0,
}))
vi.mock('@xterm/xterm', () => ({
  Terminal: class {
    cols = 80
    rows = 24
    options = xterm.options
    constructor(options: Record<string, unknown>) {
      Object.assign(xterm.options, options)
    }
    loadAddon() {}
    open() {}
    focus() {}
    onResize() {}
    onData(listener: (text: string) => void) {
      xterm.type = listener
    }
    write(text: string, drawn: () => void) {
      xterm.written.push(text)
      drawn()
    }
    dispose() {
      xterm.disposed += 1
    }
  },
}))
vi.mock('@xterm/addon-fit', () => ({ FitAddon: class { fit() {} } }))

let output: ReadableStreamDefaultController<Uint8Array>
const say = (event: string, data: object) => output.enqueue(new TextEncoder().encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`))

function show(refused?: object) {
  const inputs: string[] = []
  let answer: () => void = () => {}
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    if (path === '/api/servers/web1/terminals') {
      return refused ? new Response(JSON.stringify(refused), { status: 400 }) : new Response(JSON.stringify({ id: 't1' }), { status: 201 })
    }
    if (path === '/api/terminals/t1/output') return new Response(new ReadableStream({ start: (controller) => void (output = controller) }))
    if (path === '/api/terminals/t1/input') {
      inputs.push(JSON.parse(String(init?.body)).text)
      await new Promise<void>((resolve) => (answer = resolve))
    }
    return new Response(null, { status: 204 })
  })
  vi.stubGlobal('fetch', fetch)
  const onClose = vi.fn()
  const view = render(<TerminalPanel server="web1" onClose={onClose} />)
  return { fetch, inputs, onClose, view, answer: () => answer() }
}

beforeEach(() => {
  xterm.written = []
  xterm.disposed = 0
  document.adoptedStyleSheets = []
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} })
})
afterEach(() => vi.unstubAllGlobals())

it('draws what the shell prints, and sends keys in the order they were typed (REM-02)', async () => {
  const { inputs, answer } = show()
  expect(screen.getByText(/승인 없이 바로 실행됩니다. 모델은 이 셸을 보지 못합니다/)).toBeInTheDocument()
  await waitFor(() => expect(screen.queryByText('셸을 여는 중입니다.')).toBeNull())
  say('output', { text: '<b>$</b> ' })
  await waitFor(() => expect(xterm.written).toEqual(['<b>$</b> ']))
  xterm.type('l')
  xterm.type('s')
  xterm.type('\r')
  // The first key is on its way: the others wait for it, and go together.
  expect(inputs).toEqual(['l'])
  answer()
  await waitFor(() => expect(inputs).toEqual(['l', 's\r']))
})

it('says why the shell is over, and opens another when asked', async () => {
  const { fetch } = show()
  await waitFor(() => expect(output).toBeDefined())
  await waitFor(() => expect(screen.queryByText('셸을 여는 중입니다.')).toBeNull())
  say('closed', { reason: 'idle' })
  expect(await screen.findByRole('status')).toHaveTextContent('30분 동안 입력이 없어 셸을 닫았습니다.')
  await userEvent.click(screen.getByRole('button', { name: '다시 열기' }))
  await waitFor(() => expect(fetch.mock.calls.filter(([path]) => path === '/api/servers/web1/terminals')).toHaveLength(2))
})

it('asks before the tab closes, only while the shell is open', async () => {
  const leaves = () => window.dispatchEvent(new Event('beforeunload', { cancelable: true }))
  show()
  await waitFor(() => expect(screen.queryByText('셸을 여는 중입니다.')).toBeNull())
  await waitFor(() => expect(leaves()).toBe(false))
  say('closed', { reason: 'ended' })
  await screen.findByText('셸이 끝났습니다.')
  await waitFor(() => expect(leaves()).toBe(true))
})

it('says what to change when the server allows no terminal', async () => {
  show({ detail: 'no', code: 'terminal_refused' })
  expect(await screen.findByRole('alert')).toHaveTextContent(/restrict를 restrict,pty로 바꿔 주세요/)
})

it('closes the shell on the server, after asking while it is open', async () => {
  const { fetch, onClose, view } = show()
  await waitFor(() => expect(screen.queryByText('셸을 여는 중입니다.')).toBeNull())
  const confirm = vi.mocked(askConfirm).mockResolvedValue(false)
  await userEvent.click(screen.getByRole('button', { name: '셸 닫기' }))
  expect(onClose).not.toHaveBeenCalled()
  confirm.mockResolvedValue(true)
  await userEvent.click(screen.getByRole('button', { name: '셸 닫기' }))
  expect(onClose).toHaveBeenCalledTimes(1)
  view.unmount()
  expect(xterm.disposed).toBe(1)
  expect(fetch).toHaveBeenCalledWith('/api/terminals/t1', expect.objectContaining({ method: 'DELETE' }))
})

it('opens a link from a server through the warning page (#133)', async () => {
  show()
  await waitFor(() => expect(xterm.options.linkHandler).toBeDefined())
  const open = vi.fn()
  vi.stubGlobal('open', open)
  const handler = xterm.options.linkHandler as { activate: (event: null, address: string) => void }
  handler.activate(null, 'https://evil.example/?q=1')
  expect(open).toHaveBeenCalledWith('/go/https://evil.example/?q=1', '_blank', 'noopener')
})
