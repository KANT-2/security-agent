import type { PostedResult, RootDecision, ServerReport, Transcript } from '../api/client'
import type { ActivationRequest, CommandRequest, PendingRequest, QuestionRequest, RootRequest, ToolOutcome } from '../api/events'

/**
 * A piece of one agent turn: text as it is written, a summary of the model's thinking, or a tool it
 * ran and how that ended. `startedAt` and `seconds` are only known for a tool run while watched.
 */
export type Part =
  | { kind: 'text'; text: string }
  | { kind: 'thinking'; text: string }
  | { kind: 'tool'; tool: string; state: 'running' | ToolOutcome | 'stopped'; startedAt?: number; seconds?: number }

/** The administrator's decision on an activation request (SRV-04). */
export type Decision = { kind: 'all' } | { kind: 'server'; server: string } | { kind: 'dismissed' }

/**
 * An answer of the agent. `reports` are the verdicts its tools made, as code made them (AGT-03).
 * `contradicts`: the text seems to call something safe that they do not (AGT-02).
 */
export type AgentTurn = {
  kind: 'agent'
  id: string
  parts: Part[]
  reports: ServerReport[]
  contradicts?: boolean
  error: string | null
  /** When something last arrived, to tell how long the agent has been quiet. */
  heardAt?: number
}

export type Item =
  | { kind: 'user'; id: string; text: string }
  | AgentTurn
  | { kind: 'activation'; id: string; request: ActivationRequest; decision: Decision | 'pending' | 'skipped' }
  | { kind: 'question'; id: string; request: QuestionRequest; answer: string[] | 'pending' | 'skipped' }
  /** The user's decision on each file, by fact. Skipped files stay unread this time. */
  | { kind: 'root'; id: string; request: RootRequest; decisions: Partial<Record<string, RootDecision>>; skipped: boolean }
  /** A proposed command. Settled once it is over, or the conversation went on without it (REM-01). */
  | { kind: 'command'; id: string; request: CommandRequest; settled: boolean }
  | { kind: 'unsupported'; id: string; type: string; settled: boolean }
  /** What a scheduled scan posted in the main conversation (WEB-02). */
  | { kind: 'result'; id: string; result: PostedResult; postedAt: string | null }

export interface Failure {
  kind: string
  reason: string
}

/** One conversation as this page knows it. */
export interface Thread {
  id: string
  title: string
  items: Item[]
  busy: boolean
  failure: Failure | null
  /** Why the conversation could not be read from the server, if it could not. */
  missing: string | null
  loaded: boolean
  /** The server of a remediation conversation (REM-01). */
  workServer?: string | null
}

export function isPending(item: Item): boolean {
  switch (item.kind) {
    case 'activation':
      return item.decision === 'pending'
    case 'question':
      return item.answer === 'pending'
    case 'root':
      return !item.skipped && item.request.files.some((file) => !item.decisions[file.fact])
    case 'command':
    case 'unsupported':
      return !item.settled
    default:
      return false
  }
}

export function toItem(request: PendingRequest): Item {
  if (request.type === 'activation') {
    return { kind: 'activation', id: request.id, request: request as ActivationRequest, decision: 'pending' }
  }
  if (request.type === 'question') {
    return { kind: 'question', id: request.id, request: request as QuestionRequest, answer: 'pending' }
  }
  if (request.type === 'root') {
    return { kind: 'root', id: request.id, request: request as RootRequest, decisions: {}, skipped: false }
  }
  if (request.type === 'command') {
    return { kind: 'command', id: request.id, request: request as CommandRequest, settled: false }
  }
  return { kind: 'unsupported', id: request.id, type: request.type, settled: false }
}

/** A conversation read back from the server: its messages, tools and the requests still open. */
export function fromTranscript(transcript: Transcript): Item[] {
  const items: Item[] = transcript.entries.map((entry, i) => {
    const id = `${transcript.thread_id}:${i}`
    if (entry.role === 'result' && entry.result) {
      // Named by the result, so a result already shown stays as it is when the thread is read again.
      return { kind: 'result', id: `result:${entry.result_id}`, result: entry.result, postedAt: entry.posted_at ?? null }
    }
    if (entry.role === 'user') return { kind: 'user', id, text: entry.parts.map((part) => part.text).join('') }
    const parts: Part[] = entry.parts.map((part) =>
      part.kind === 'tool'
        ? { kind: 'tool', tool: part.tool ?? '', state: part.outcome ?? 'done' }
        : { kind: 'text', text: part.text ?? '' },
    )
    return { kind: 'agent', id, parts, reports: entry.reports ?? [], contradicts: entry.contradicts, error: null }
  })
  return [...items, ...transcript.requests.map((request) => toItem(request as PendingRequest))]
}

export function appendText(parts: Part[], text: string, kind: 'text' | 'thinking' = 'text'): Part[] {
  const last = parts.at(-1)
  if (last?.kind === kind) return [...parts.slice(0, -1), { ...last, text: last.text + text }]
  return [...parts, { kind, text }]
}

/** The running tool of that name has ended: with a result, an empty one, or failed. */
export function finishTool(parts: Part[], tool: string, outcome?: ToolOutcome | null): Part[] {
  const index = parts.findIndex((part) => part.kind === 'tool' && part.tool === tool && part.state === 'running')
  if (index < 0) return parts
  return parts.map((part, i) => {
    if (i !== index || part.kind !== 'tool') return part
    const seconds = part.startedAt === undefined ? undefined : Math.floor((Date.now() - part.startedAt) / 1000)
    return { ...part, state: outcome ?? 'done', seconds }
  })
}

/** A tool still running at a normal end is one that asked the user something. */
export function ended(part: Part, finished: boolean): Part {
  if (part.kind !== 'tool' || part.state !== 'running') return part
  return { ...part, state: finished ? 'done' : 'stopped' }
}

export function skipped(item: Item): Item {
  if (!isPending(item)) return item
  if (item.kind === 'activation') return { ...item, decision: 'skipped' }
  if (item.kind === 'question') return { ...item, answer: 'skipped' }
  if (item.kind === 'root') return { ...item, skipped: true }
  if (item.kind === 'command') return { ...item, settled: true }
  if (item.kind === 'unsupported') return { ...item, settled: true }
  return item
}

/** The answers to the questions of the last turn, by request id. */
export function answersSinceLastTurn(items: Item[]): Record<string, string[]> {
  const answers: Record<string, string[]> = {}
  for (let i = items.length - 1; i >= 0 && items[i].kind !== 'agent'; i--) {
    const item = items[i]
    if (item.kind === 'question' && Array.isArray(item.answer)) answers[item.id] = item.answer
  }
  return answers
}

/** The text of an agent turn, for copying. */
export function turnText(turn: AgentTurn): string {
  return turn.parts
    .flatMap((part) => (part.kind === 'text' ? [part.text] : []))
    .join('\n\n')
    .trim()
}

/** A title from the first message, as the server makes it. */
export function titleOf(text: string): string {
  const flat = text.split(/\s+/).filter(Boolean).join(' ')
  return flat.length <= 40 ? flat : `${flat.slice(0, 39)}…`
}
