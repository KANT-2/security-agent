import { useQueryClient } from '@tanstack/react-query'
import { startTransition, useCallback, useRef, useState } from 'react'
import {
  ApiError,
  deleteJson,
  getJson,
  type NewConversation,
  postJson,
  postStream,
  type RootDecision,
  type RootGrantSummary,
  type Transcript,
} from '../api/client'
import { readEvents } from '../api/events'
import { explain } from '../api/explain'
import { decideCheck } from '../checks/decideCheck'
import i18n from '../i18n/i18n'
import type { ModelChoice } from './modelChoice'
import {
  type AgentTurn,
  answersSinceLastTurn,
  appendText,
  type Decision,
  ended,
  finishTool,
  fromTranscript,
  isPending,
  type Item,
  skipped,
  type Thread,
  titleOf,
  toItem,
} from './conversation'
import { asError } from '../common/asError'

type Action = 'messages' | 'retry' | 'resume'

/** Runs `draw` before the next frame is painted; in a page without frames, soon. */
function nextFrame(draw: () => void): () => void {
  if (typeof requestAnimationFrame === 'function') {
    const frame = requestAnimationFrame(draw)
    return () => cancelAnimationFrame(frame)
  }
  const timer = setTimeout(draw, 16)
  return () => clearTimeout(timer)
}

/**
 * Every conversation of this page, shown while the model writes (WEB-01).
 *
 * A conversation keeps receiving its answer when the user switches to another one. Decisions on
 * activation requests go to the check API; continuing afterwards only lets the model read them
 * (SRV-04). Answers to questions go with the continuation.
 */
export function useConversations(choice: ModelChoice) {
  const queryClient = useQueryClient()
  const [threads, setThreadsState] = useState<Record<string, Thread>>({})
  // Runs finish at different times, so each reads the latest threads, not its render's.
  const latest = useRef(threads)

  function setThreads(change: (threads: Record<string, Thread>) => Record<string, Thread>) {
    latest.current = change(latest.current)
    setThreadsState(latest.current)
  }

  function update(id: string, change: (thread: Thread) => Thread) {
    setThreads((current) => (current[id] ? { ...current, [id]: change(current[id]) } : current))
  }

  function updateItems(id: string, change: (items: Item[]) => Item[]) {
    update(id, (thread) => ({ ...thread, items: change(thread.items) }))
  }

  function updateTurn(id: string, turn: string, change: (turn: AgentTurn) => AgentTurn) {
    updateItems(id, (items) => items.map((item) => (item.kind === 'agent' && item.id === turn ? change(item) : item)))
  }

  function create(id: string, title: string, loaded: boolean) {
    setThreads((current) => ({
      ...current,
      [id]: { id, title, items: [], busy: false, failure: null, missing: null, loaded },
    }))
  }

  /** Read a conversation from the server, unless this page already has it. */
  // It only touches the ref and the state setter, so one function serves every render.
  const load = useCallback(async (id: string) => {
    if (latest.current[id]) return
    create(id, '', false)
    try {
      const transcript = await getJson<Transcript>(`/api/chat/${id}`)
      // A long conversation takes a while to draw: it is drawn in pieces, between frames.
      startTransition(() =>
        update(id, (thread) => ({
          ...thread,
          title: transcript.title,
          items: fromTranscript(transcript),
          loaded: true,
          workServer: transcript.work_server,
        })),
      )
    } catch (e) {
      const missing =
        e instanceof ApiError && e.status === 404
          ? i18n.t('chat.missing')
          : i18n.t('chat.loadFailed', { reason: asError(e).message })
      update(id, (thread) => ({ ...thread, missing, loaded: true }))
    }
  }, [])

  /**
   * Add the results a scheduled scan posted since the conversation was read (WEB-02). New ones
   * always come last, so they are added at the end; those already shown stay as they are.
   */
  const addResults = useCallback(async (id: string) => {
    if (!latest.current[id]?.loaded) return
    try {
      const transcript = await getJson<Transcript>(`/api/chat/${id}`)
      const results = fromTranscript(transcript).filter((item) => item.kind === 'result')
      updateItems(id, (items) => {
        const shown = new Set(items.map((item) => item.id))
        return [...items, ...results.filter((item) => !shown.has(item.id))]
      })
    } catch {
      // Shown when the conversation is read again.
    }
  }, [])

  async function run(id: string, action: Action, body: object = {}) {
    const turn = crypto.randomUUID()
    update(id, (thread) => ({
      ...thread,
      busy: true,
      failure: null,
      items: [...thread.items, { kind: 'agent', id: turn, parts: [], reports: [], error: null, heardAt: Date.now() }],
    }))
    let finished = false
    // Text comes in many small pieces, often several a frame: the screen takes them once a frame.
    let unshown = ''
    let kind: 'text' | 'thinking' = 'text'
    let cancel: (() => void) | null = null
    const show = () => {
      cancel?.()
      cancel = null
      if (!unshown) return
      const text = unshown
      unshown = ''
      updateTurn(id, turn, (t) => ({ ...t, heardAt: Date.now(), parts: appendText(t.parts, text, kind) }))
    }
    try {
      const response = await postStream(`/api/chat/${id}/${action}`, { ...choice, ...body })
      for await (const event of readEvents(response)) {
        // Whatever else happens comes after the text before it.
        if (event.event !== kind) show()
        switch (event.event) {
          case 'text':
          case 'thinking':
            kind = event.event
            unshown += event.data.text
            cancel ??= nextFrame(show)
            break
          case 'tool_start':
            updateTurn(id, turn, (t) => ({
              ...t,
              heardAt: Date.now(),
              parts: [...t.parts, { kind: 'tool', tool: event.data.tool, state: 'running', startedAt: Date.now() }],
            }))
            break
          case 'tool_end':
            updateTurn(id, turn, (t) => ({ ...t, heardAt: Date.now(), parts: finishTool(t.parts, event.data.tool, event.data.outcome) }))
            break
          case 'activation_request': {
            const { requests } = event.data
            updateItems(id, (items) => [...items, ...requests.map(toItem)])
            break
          }
          case 'end': {
            finished = true
            // The verdicts of code, shown under the answer whatever the model wrote (AGT-03).
            const { reports, contradicts } = event.data
            if (reports.length > 0) updateTurn(id, turn, (t) => ({ ...t, reports, contradicts }))
            const reason = event.data.stop_reason
            // A hook stopped the turn before the model, for example as a duplicate.
            if (reason) updateTurn(id, turn, (t) => ({ ...t, error: asError(reason) }))
            break
          }
          case 'model_failure':
            update(id, (thread) => ({ ...thread, failure: event.data }))
            break
          case 'error':
            updateTurn(id, turn, (t) => ({ ...t, error: new ApiError(0, explain(event.data) ?? event.data.detail, { explained: explain(event.data) !== null, code: event.data.code }) }))
            break
        }
      }
    } catch (e) {
      show()
      updateTurn(id, turn, (t) => ({ ...t, error: asError(e) }))
    } finally {
      show()
      updateTurn(id, turn, (t) => ({ ...t, parts: t.parts.map((part) => ended(part, finished)) }))
      updateItems(id, (items) =>
        items.filter(
          (item) =>
            !(item.kind === 'agent' && item.id === turn && item.parts.length === 0 && item.reports.length === 0 && !item.error),
        ),
      )
      update(id, (thread) => ({ ...thread, busy: false }))
      void queryClient.invalidateQueries({ queryKey: ['conversations'] })
    }
  }

  /** Continue once nothing is left to settle; every pending request is answered at once. */
  function continueIfSettled(id: string) {
    const items = latest.current[id]?.items ?? []
    if (items.some(isPending)) return
    void run(id, 'resume', { answers: answersSinceLastTurn(items) })
  }

  /** Start a new conversation with its first message, and return its id. The server makes the id. */
  async function start(text: string): Promise<string> {
    const { id } = await postJson<NewConversation>('/api/chat')
    create(id, titleOf(text), true)
    send(id, text)
    return id
  }

  function send(id: string, text: string) {
    // One made for its server before its first message has no title yet (REM-01).
    update(id, (thread) => ({ ...thread, title: thread.title || titleOf(text) }))
    updateItems(id, (items) => [...items, { kind: 'user', id: crypto.randomUUID(), text }])
    void run(id, 'messages', { text })
  }

  /** Save the decision through the check API, then let the model read it. Throws if saving fails. */
  async function decide(id: string, request: string, decision: Decision) {
    const item = latest.current[id]?.items.find((other) => other.id === request)
    if (item?.kind !== 'activation') return
    const { check, version } = item.request
    await decideCheck(check, version, decision)
    updateItems(id, (items) =>
      items.map((other) => (other.id === request && other.kind === 'activation' ? { ...other, decision } : other)),
    )
    continueIfSettled(id)
  }

  /** Save the decision on one file through the server API, then go on once every file has one. */
  async function decideRoot(id: string, request: string, fact: string, decision: RootDecision) {
    const item = latest.current[id]?.items.find((other) => other.id === request)
    if (item?.kind !== 'root') return
    const server = encodeURIComponent(item.request.server)
    await postJson<RootGrantSummary>(`/api/servers/${server}/root/${encodeURIComponent(fact)}`, { decision })
    updateItems(id, (items) =>
      items.map((other) =>
        other.id === request && other.kind === 'root' ? { ...other, decisions: { ...other.decisions, [fact]: decision } } : other,
      ),
    )
    continueIfSettled(id)
  }

  /** A proposed command is over: the model reads how it ended from the server (REM-01). */
  function settleCommand(id: string, request: string) {
    updateItems(id, (items) =>
      items.map((other) => (other.id === request && other.kind === 'command' ? { ...other, settled: true } : other)),
    )
    continueIfSettled(id)
  }

  function answer(id: string, request: string, values: string[]) {
    updateItems(id, (items) =>
      items.map((other) => (other.id === request && other.kind === 'question' ? { ...other, answer: values } : other)),
    )
    continueIfSettled(id)
  }

  /** Go on without settling: drafts stay drafts, and open questions get no answer. */
  function skip(id: string) {
    updateItems(id, (items) => items.map(skipped))
    continueIfSettled(id)
  }

  async function remove(id: string) {
    await deleteJson(`/api/chat/${id}`)
    setThreads((current) => {
      const rest = { ...current }
      delete rest[id]
      return rest
    })
    await queryClient.invalidateQueries({ queryKey: ['conversations'] })
  }

  return {
    threads,
    load,
    addResults,
    start,
    send,
    retry: (id: string) => void run(id, 'retry'),
    decide,
    decideRoot,
    settleCommand,
    answer,
    skip,
    remove,
  }
}
