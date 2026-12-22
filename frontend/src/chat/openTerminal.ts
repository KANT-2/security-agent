import { FitAddon } from '@xterm/addon-fit'
import { Terminal } from '@xterm/xterm'
import '@xterm/xterm/css/xterm.css'
import { ApiError, deleteJson, getStream, postEmpty, postJson, type TerminalInfo } from '../api/client'
import { readEvents } from '../api/events'
import { adoptStyles } from './adoptStyles'
import { goLink } from './goLink'

export interface TerminalHandlers {
  onOpen: () => void
  /** The shell is over: why, or the error that kept it from opening. */
  onOver: (reason: string, error?: Error) => void
}

const THEME = { background: '#2a1f25', foreground: '#fbf4ee', cursor: '#f8bad5', selectionBackground: '#7d2b60' }

/**
 * A shell on `server` shown in `host` (REM-02). Returns what closes it.
 *
 * What the server prints is only drawn: a link in it goes through the warning page (#133), and
 * nothing it sends can change the page, its title or the clipboard.
 */
export function openTerminal(host: HTMLElement, server: string, { onOpen, onOver }: TerminalHandlers): () => void {
  const styles = getComputedStyle(document.documentElement)
  const terminal = new Terminal({
    fontFamily: styles.getPropertyValue('--mono') || 'monospace',
    fontSize: 13,
    theme: THEME,
    linkHandler: { activate: (_, address) => void window.open(goLink(address), '_blank', 'noopener') },
  })
  const fit = new FitAddon()
  terminal.loadAddon(fit)
  terminal.open(host)
  const dropStyles = adoptStyles(host)
  fit.fit()

  const leaving = new AbortController()
  let path: string | null = null
  let over = false
  let typed = ''
  let sending = false

  function finish(reason: string, error?: Error) {
    if (over) return
    over = true
    terminal.options.disableStdin = true
    if (!leaving.signal.aborted) onOver(reason, error)
  }

  /** Keys go in the order they were typed: one request at a time, with all that waits. */
  async function send() {
    if (sending || !path) return
    sending = true
    try {
      while (typed && !over) {
        const text = typed.slice(0, MOST_TYPED)
        typed = typed.slice(MOST_TYPED)
        await postEmpty(`${path}/input`, { text }, AbortSignal.timeout(MOST_WAIT))
      }
    } catch (e) {
      finish('lost', e as Error)
      leaving.abort()
    } finally {
      sending = false
    }
  }

  async function run() {
    try {
      const size = { columns: terminal.cols, rows: terminal.rows }
      const { id } = await postJson<TerminalInfo>(`/api/servers/${encodeURIComponent(server)}/terminals`, size, AbortSignal.timeout(MOST_WAIT))
      path = `/api/terminals/${id}`
      if (leaving.signal.aborted) {
        // Closed while it was opening.
        void deleteJson(path).catch(() => {})
        return
      }
      const response = await getStream(`${path}/output`, leaving.signal)
      if (terminal.cols !== size.columns || terminal.rows !== size.rows) resized()
      onOpen()
      terminal.focus()
      void send()
      for await (const { event, data } of readEvents(response) as AsyncIterable<{ event: string; data: Record<string, string> }>) {
        // Waiting until it is drawn slows the server down, rather than filling the page's memory.
        if (event === 'output') await new Promise<void>((drawn) => terminal.write(data.text, drawn))
        else if (event === 'closed') finish(data.reason)
        else if (event === 'error') finish('lost', new ApiError(0, data.detail))
      }
      finish('lost')
    } catch (e) {
      finish(path ? 'lost' : 'failed', e as Error)
    }
  }

  function resized() {
    if (path && !over) void postEmpty(`${path}/size`, { columns: terminal.cols, rows: terminal.rows }).catch(() => {})
  }

  terminal.onData((text) => {
    typed += text
    void send()
  })
  terminal.onResize(resized)
  const observer = new ResizeObserver(() => fit.fit())
  observer.observe(host)
  void run()

  return () => {
    leaving.abort()
    observer.disconnect()
    dropStyles()
    if (path && !over) void deleteJson(path).catch(() => {})
    over = true
    terminal.dispose()
  }
}

/** The longest a request may take. After it the shell is over and can be opened again, not frozen. */
const MOST_WAIT = 45_000

/** The most the server takes in one request. */
const MOST_TYPED = 50_000
