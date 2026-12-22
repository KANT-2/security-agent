import { reached, type ServerReport } from './client'

/** A check the model wrote and wants applied. The administrator decides through the check API. */
export interface ActivationRequest {
  id: string
  type: 'activation'
  check: string
  version: number
  source: string
}

export interface QuestionOption {
  label: string
  description?: string
}

/** A question the model asks the user. The answer is a list of chosen labels or typed text. */
export interface QuestionRequest {
  id: string
  type: 'question'
  question: string
  /** A short topic shown beside the question. */
  header?: string
  options: QuestionOption[]
  multi_select?: boolean
}

/** A file of the fact catalog that the scan account could not read. */
export interface RootFile {
  fact: string
  path: string
}

/**
 * Files a scan could read only as root (SRV-05). Built from the fact catalog, never by the model.
 * The user decides on each file through the server API.
 */
export interface RootRequest {
  id: string
  type: 'root'
  server: string
  files: RootFile[]
}

/**
 * A command the model proposed for a server (REM-01). Only its number is here: the command itself is
 * read from the server, and the administrator decides through the command API.
 */
export interface CommandRequest {
  id: string
  type: 'command'
  command: number
  server: string
}

/** How a tool call ended: with a result, with an empty one, or failed. The result itself is never sent. */
export type ToolOutcome = 'done' | 'empty' | 'failed'

/** What the user has to settle before the conversation goes on (Reply.activation_requests on the server). */
export type PendingRequest = ActivationRequest | QuestionRequest | RootRequest | CommandRequest | { id: string; type: string }

/**
 * The events of a conversation stream, in the order the server sends them (WEB-01).
 *
 * `end` always comes last, unless an `error` stopped the turn. It carries the verdicts code made
 * (AGT-03), whether the answer seems to call something safe that they do not (AGT-02), and why a
 * hook stopped the turn, if one did.
 */
export type ChatEvent =
  | { event: 'text'; data: { text: string } }
  | { event: 'thinking'; data: { text: string } }
  | { event: 'tool_start'; data: { tool: string } }
  | { event: 'tool_end'; data: { tool: string; outcome?: ToolOutcome | null } }
  | { event: 'activation_request'; data: { requests: PendingRequest[] } }
  | { event: 'model_failure'; data: { kind: string; reason: string } }
  | { event: 'end'; data: { reports: ServerReport[]; stop_reason: string; contradicts?: boolean } }
  | { event: 'error'; data: { detail: string; code?: string } }

/** Read server-sent events from a response as they arrive. */
export async function* readEvents(response: Response): AsyncGenerator<ChatEvent> {
  if (!response.body) return
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader()
  let buffer = ''
  for (;;) {
    const { value, done } = await reached(reader.read())
    if (done) break
    buffer = (buffer + value).replace(/\r\n?/g, '\n')
    let end = buffer.indexOf('\n\n')
    while (end >= 0) {
      const event = parseEvent(buffer.slice(0, end))
      buffer = buffer.slice(end + 2)
      if (event) yield event
      end = buffer.indexOf('\n\n')
    }
  }
}

/** Parse one event block. Comments, such as keep-alive pings, give null. */
export function parseEvent(block: string): ChatEvent | null {
  let event = 'message'
  const data: string[] = []
  for (const line of block.split('\n')) {
    if (line === '' || line.startsWith(':')) continue
    const colon = line.indexOf(':')
    const field = colon < 0 ? line : line.slice(0, colon)
    const value = colon < 0 ? '' : line.slice(colon + 1).replace(/^ /, '')
    if (field === 'event') event = value
    if (field === 'data') data.push(value)
  }
  if (data.length === 0) return null
  return { event, data: JSON.parse(data.join('\n')) } as ChatEvent
}
