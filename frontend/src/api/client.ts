import type { components } from './schema'

export type ModelSummary = components['schemas']['ModelSummary']
export type ServerSummary = components['schemas']['ServerSummary']
export type ConversationSummary = components['schemas']['ConversationSummary']
export type Transcript = components['schemas']['Transcript']
export type NewConversation = components['schemas']['NewConversation']
export type CheckSummary = components['schemas']['CheckSummary']
export type CheckDetail = components['schemas']['CheckDetail']
export type RootDecision = components['schemas']['RootDecision']
export type RootGrantSummary = components['schemas']['RootGrantSummary']
export type SudoRulesText = components['schemas']['SudoRulesText']
export type ServerForm = components['schemas']['ServerForm']
export type ServerRegistration = components['schemas']['ServerRegistration']
export type HostKeySummary = components['schemas']['HostKeySummary']
export type ConnectionTest = components['schemas']['ConnectionTest']
export type UnknownReason = components['schemas']['UnknownReason']
export type MainConversationInfo = components['schemas']['MainConversationInfo']
export type ScanActivity = components['schemas']['ScanActivity']
export type PostedResult = components['schemas']['PostedResult']
export type ServerReport = components['schemas']['ServerReport']
export type UserSettings = components['schemas']['UserSettings']
export type PageSession = components['schemas']['PageSession']
export type PageUser = components['schemas']['PageUser']
export type EnrollmentInfo = components['schemas']['EnrollmentInfo']
export type RecoveryCodes = components['schemas']['RecoveryCodes']
export type UserSummary = components['schemas']['UserSummary']
export type SetupCodeInfo = components['schemas']['SetupCodeInfo']

// The server refuses changes without this header, which other sites cannot send (CSRF).
const GUARD = { 'X-Vuln-Agent': '1' }

export class ApiError extends Error {
  readonly status: number
  /** Why signing in was refused (wrong, locked, pending, disabled), for the page to say in its words. */
  readonly outcome: string | null

  constructor(status: number, message: string, outcome: string | null = null) {
    super(message)
    this.status = status
    this.outcome = outcome
  }
}

export async function getJson<T>(path: string): Promise<T> {
  return parse<T>(await fetch(path))
}

export async function postJson<T>(path: string, body: unknown = {}): Promise<T> {
  return parse<T>(await post(path, body))
}

export async function deleteJson(path: string): Promise<void> {
  const response = await fetch(path, { method: 'DELETE', headers: GUARD })
  if (!response.ok) throw await apiError(response)
}

/** POST for an answer with no body, such as signing out. */
export async function postEmpty(path: string): Promise<void> {
  const response = await post(path, {})
  if (!response.ok) throw await apiError(response)
}

/** Start a request whose answer is a stream of server-sent events. */
export async function postStream(path: string, body: unknown, signal?: AbortSignal) {
  const response = await post(path, body, signal)
  if (!response.ok || !response.body) throw await apiError(response)
  return response
}

function post(path: string, body: unknown, signal?: AbortSignal) {
  return fetch(path, {
    method: 'POST',
    headers: { ...GUARD, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal,
  })
}

async function parse<T>(response: Response): Promise<T> {
  if (!response.ok) throw await apiError(response)
  return (await response.json()) as T
}

async function apiError(response: Response): Promise<ApiError> {
  const text = await response.text()
  try {
    const parsed: unknown = JSON.parse(text)
    if (parsed && typeof parsed === 'object' && 'detail' in parsed) {
      const outcome = 'outcome' in parsed && typeof parsed.outcome === 'string' ? parsed.outcome : null
      return new ApiError(response.status, String(parsed.detail), outcome)
    }
  } catch {
    // Not JSON: show the text as it is.
  }
  return new ApiError(response.status, text || response.statusText)
}
