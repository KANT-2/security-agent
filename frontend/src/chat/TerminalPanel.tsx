import { SquareTerminal, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { askConfirm } from '../common/askConfirm'

type State = { state: 'opening' | 'open' } | { state: 'over'; reason: string; error: string | null }

const REASONS = ['ended', 'closed', 'left', 'idle', 'refused', 'lost'] as const

/**
 * The administrator's own shell on a server, beside the page (REM-02). What they type runs at
 * once as the work account: it is their decision, so nothing is approved, and the model neither
 * sees nor types in it. Only that a shell was open is recorded.
 */
export function TerminalPanel({ server, onClose }: { server: string; onClose: () => void }) {
  const { t } = useTranslation()
  const host = useRef<HTMLDivElement>(null)
  const [state, setState] = useState<State>({ state: 'opening' })
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    let close: (() => void) | null = null
    let gone = false
    // Loaded when a shell is first opened: most visits never need it.
    import('./openTerminal').then(
      ({ openTerminal }) => {
        if (gone || !host.current) return
        close = openTerminal(host.current, server, {
          onOpen: () => setState({ state: 'open' }),
          onOver: (reason, error) => setState({ state: 'over', reason, error: error?.message ?? null }),
        })
      },
      (error: Error) => !gone && setState({ state: 'over', reason: 'failed', error: error.message }),
    )
    return () => {
      gone = true
      close?.()
    }
  }, [server, attempt])

  // Ctrl+W deletes a word in a shell and searches in an editor, but a browser closes the tab with
  // it and lets no page take the key. It asks first while a shell is open.
  const open = state.state === 'open'
  useEffect(() => {
    if (!open) return
    const ask = (event: BeforeUnloadEvent) => event.preventDefault()
    window.addEventListener('beforeunload', ask)
    return () => window.removeEventListener('beforeunload', ask)
  }, [open])

  function again() {
    setState({ state: 'opening' })
    setAttempt((n) => n + 1)
  }

  async function leave() {
    if (state.state === 'over' || (await askConfirm(t('terminal.confirmClose'), t('confirm.close')))) onClose()
  }

  const reason = state.state === 'over' ? REASONS.find((known) => known === state.reason) : undefined
  return (
    <section className="terminal-panel" aria-label={t('terminal.label', { server })}>
      <header>
        <SquareTerminal size={16} aria-hidden="true" />
        <h2>
          <Trans i18nKey="terminal.title" components={{ server: <code>{server}</code> }} />
        </h2>
        <button type="button" className="icon-button" aria-label={t('terminal.close')} onClick={() => void leave()}>
          <X size={18} aria-hidden="true" />
        </button>
      </header>
      <p className="terminal-lead">{t('terminal.lead')}</p>
      {state.state === 'opening' && <p role="status">{t('terminal.opening')}</p>}
      {state.state === 'over' && (
        <div className="terminal-over">
          <p role={state.error ? 'alert' : 'status'}>
            {reason ? t(`terminal.over.${reason}`) : t('terminal.failed')} {state.error}
          </p>
          <button type="button" className="button" onClick={again}>
            {t('terminal.again')}
          </button>
        </div>
      )}
      <div className="terminal-frame">
        <div className="terminal-host" ref={host} />
      </div>
    </section>
  )
}
