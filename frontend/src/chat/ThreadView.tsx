import { ArrowDown, Check, Copy } from 'lucide-react'
import { memo, startTransition, useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { RootDecision } from '../api/client'
import { ActivationCard } from './ActivationCard'
import { AgentTurnView } from './AgentTurnView'
import { type AgentTurn, type Decision, isPending, type Item, type Thread, turnText } from './conversation'
import { CommandCard } from './CommandCard'
import { FailureNotice } from './FailureNotice'
import { Logo } from './Logo'
import { QuestionCard } from './QuestionCard'
import { ResultCard } from './ResultCard'
import { RootRequestCard } from './RootRequestCard'
import { useStickToBottom } from './useStickToBottom'

/** How many messages a long conversation shows at first, and adds each time the user scrolls up. */
export const PAGE = 40

interface Props {
  thread: Thread
  canRetry: boolean
  /** Whether the user makes the administrator's decisions; other users see them as waiting. */
  canDecide?: boolean
  onRetry: () => void
  onDecide: (request: string, decision: Decision) => Promise<void>
  onDecideRoot: (request: string, fact: string, decision: RootDecision) => Promise<void>
  onSettleCommand?: (request: string) => void
  onAnswer: (request: string, values: string[]) => void
  onSkip: () => void
}

/**
 * The messages of one conversation: the user's on the right, the agent's across the column.
 *
 * Give it a key per conversation: it opens each one at its newest message. A long conversation
 * shows its latest messages, and earlier ones as the user scrolls up. While the agent writes,
 * only its answer is drawn again.
 */
export function ThreadView(props: Props) {
  const { thread, canRetry, canDecide = true, onRetry, onSkip } = props
  const { t } = useTranslation()
  const content = useRef<HTMLDivElement>(null)
  const earlier = useRef<HTMLDivElement>(null)

  // The same handlers on every render, calling the latest ones, so unchanged messages are skipped.
  const latest = useRef(props)
  useLayoutEffect(() => {
    latest.current = props
  })
  const onDecide = useCallback((request: string, decision: Decision) => latest.current.onDecide(request, decision), [])
  const onDecideRoot = useCallback(
    (request: string, fact: string, decision: RootDecision) => latest.current.onDecideRoot(request, fact, decision),
    [],
  )
  const onSettleCommand = useCallback((request: string) => latest.current.onSettleCommand?.(request), [])
  const onAnswer = useCallback((request: string, values: string[]) => latest.current.onAnswer(request, values), [])

  // Where the shown messages start. Fixed once the conversation is read, so new messages add to
  // the end instead of pushing earlier ones out.
  const [start, setStart] = useState<number | null>(null)
  if (start === null && thread.loaded) setStart(Math.max(0, thread.items.length - PAGE))
  const first = start ?? Math.max(0, thread.items.length - PAGE)
  const { away, toBottom, holdPosition } = useStickToBottom(content, first)

  // Drawn in pieces between frames, so scrolling and typing go on while they are.
  const showEarlier = useCallback(() => {
    holdPosition()
    startTransition(() => setStart((current) => Math.max(0, (current ?? 0) - PAGE)))
  }, [holdPosition])

  // Scrolling within three screens of the top puts the earlier messages in above, early enough to
  // be drawn before a quick scroll gets there. If they do not fill that, the new watcher sees the
  // top again and puts in more.
  useEffect(() => {
    const top = earlier.current
    if (!top || typeof IntersectionObserver === 'undefined') return
    const observer = new IntersectionObserver((entries) => entries.some((entry) => entry.isIntersecting) && showEarlier(), {
      root: top.closest('.scroll'),
      rootMargin: '300% 0px 0px 0px',
    })
    observer.observe(top)
    return () => observer.disconnect()
  }, [first, showEarlier])

  // A message the user sends brings them to the bottom, wherever they were reading. The answer's
  // turn is added with it, so look for the user's last message, not the last item.
  const last = thread.items.at(-1)
  const sent = thread.items.findLast((item) => item.kind === 'user')?.id ?? null
  useLayoutEffect(() => {
    if (sent) toBottom()
  }, [sent, toBottom])

  // Earlier messages the user scrolled up to are let go when they send one, as it takes them to
  // the bottom anyway. Hundreds of messages kept below an answer made every frame of it late
  // (WEB-01); scrolling up shows them again.
  const [seenSent, setSeenSent] = useState(sent)
  if (sent !== seenSent) {
    setSeenSent(sent)
    if (start !== null && thread.items.length - start > 2 * PAGE) setStart(thread.items.length - PAGE)
  }

  if (thread.missing) {
    return (
      <div className="thread">
        <p className="thread-missing">{thread.missing}</p>
      </div>
    )
  }

  const waiting = thread.items.some(isPending)
  return (
    <div ref={content} className="thread" role="log" aria-busy={thread.busy}>
      {!thread.loaded && (
        <p className="thinking">
          <Logo size={18} spinning />
          {t('chat.loading')}
        </p>
      )}
      {first > 0 && <div ref={earlier} className="earlier" aria-hidden="true" />}
      {thread.items.slice(first).map((item) => (
        <Message
          key={item.id}
          item={item}
          writing={thread.busy && item === last}
          canDecide={canDecide}
          onDecide={onDecide}
          onDecideRoot={onDecideRoot}
          onSettleCommand={onSettleCommand}
          onAnswer={onAnswer}
        />
      ))}
      {thread.failure && (
        <div className="msg">
          <FailureNotice failure={thread.failure} canRetry={canRetry} onRetry={onRetry} />
        </div>
      )}
      {waiting && !thread.busy && (
        <div className="msg">
          <button type="button" className="button button-quiet thread-skip" onClick={onSkip}>
            {t('chat.skip')}
          </button>
        </div>
      )}
      {away && (
        <div className="jump">
          <button type="button" className="jump-button" aria-label={t('chat.toLatest')} onClick={toBottom}>
            <ArrowDown size={18} aria-hidden="true" />
          </button>
        </div>
      )}
    </div>
  )
}

interface MessageProps {
  item: Item
  writing: boolean
  canDecide: boolean
  onDecide: (request: string, decision: Decision) => Promise<void>
  onDecideRoot: (request: string, fact: string, decision: RootDecision) => Promise<void>
  onSettleCommand: (request: string) => void
  onAnswer: (request: string, values: string[]) => void
}

/** One message. Drawn again only when it changes: earlier messages stay as they are. */
const Message = memo(function Message({ item, writing, canDecide, onDecide, onDecideRoot, onSettleCommand, onAnswer }: MessageProps) {
  const { t } = useTranslation()
  const settled = useSettled()
  return (
    <div ref={settled} className={`msg msg-${item.kind}`}>
      {item.kind === 'user' && <p className="user-bubble">{item.text}</p>}
      {item.kind === 'agent' && (
        <>
          <AgentTurnView turn={item} writing={writing} />
          {!writing && turnText(item) && <CopyButton turn={item} />}
        </>
      )}
      {item.kind === 'activation' && (
        <ActivationCard
          request={item.request}
          decision={item.decision}
          canDecide={canDecide}
          onDecide={(decision) => onDecide(item.id, decision)}
        />
      )}
      {item.kind === 'question' && (
        <QuestionCard request={item.request} answer={item.answer} onAnswer={(values) => onAnswer(item.id, values)} />
      )}
      {item.kind === 'root' && (
        <RootRequestCard
          request={item.request}
          decisions={item.decisions}
          skipped={item.skipped}
          canDecide={canDecide}
          onDecide={(fact, decision) => onDecideRoot(item.id, fact, decision)}
        />
      )}
      {item.kind === 'command' && (
        <CommandCard
          request={item.request}
          settled={item.settled}
          canDecide={canDecide}
          onSettled={() => onSettleCommand(item.id)}
        />
      )}
      {item.kind === 'unsupported' && <p className="turn-error">{t('chat.unsupported', { type: item.type })}</p>}
      {item.kind === 'result' && <ResultCard result={item.result} postedAt={item.postedAt} canDecide={canDecide} />}
    </div>
  )
})

/**
 * Marks a message the browser may skip drawing while it is far from view (WEB-01). With hundreds
 * of earlier messages, laying out and painting them all made every frame of a streamed answer
 * late. The mark comes only after the message was drawn once, so the browser knows its real
 * height and keeps it: nothing moves when it comes back into view, and the conversation keeps
 * its own place (useStickToBottom). The mark is not one React draws, so drawing the message again
 * keeps it.
 */
function useSettled() {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (typeof requestAnimationFrame === 'undefined') return
    // The first frame lays it out; its height is remembered at the end of that frame.
    let frame = requestAnimationFrame(() => {
      frame = requestAnimationFrame(() => ref.current?.setAttribute('data-settled', ''))
    })
    return () => cancelAnimationFrame(frame)
  }, [])
  return ref
}

function CopyButton({ turn }: { turn: AgentTurn }) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)
  return (
    <div className="turn-actions">
      <button
        type="button"
        className="icon-button"
        aria-label={copied ? t('chat.copied') : t('chat.copy')}
        onClick={async () => {
          await navigator.clipboard.writeText(turnText(turn))
          setCopied(true)
          setTimeout(() => setCopied(false), 1500)
        }}
      >
        {copied ? <Check size={15} aria-hidden="true" /> : <Copy size={15} aria-hidden="true" />}
      </button>
    </div>
  )
}
