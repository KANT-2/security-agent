import i18n from '../i18n/i18n'
import { explain } from './explain'
import type { components } from './schema'

export type ModelSummary = components['schemas']['ModelSummary']
export type ServerSummary = components['schemas']['ServerSummary']
export type ConversationSummary = components['schemas']['ConversationSummary']
export type Transcript = components['schemas']['Transcript']
export type NewConversation = components['schemas']['NewConversation']
export type CheckSummary = components['schemas']['CheckSummary']
export type CheckDetail = components['schemas']['CheckDetail']
export type CheckTrial = components['schemas']['CheckTrial']
export type CheckTrials = components['schemas']['CheckTrials']
export type DraftSummary = components['schemas']['DraftSummary']
export type InUseSummary = components['schemas']['InUseSummary']
export type CollectedView = components['schemas']['CollectedView']
export type ServerHistory = components['schemas']['ServerHistory']
export type HistoryScan = components['schemas']['HistoryScan']
export type HistoryChange = components['schemas']['HistoryChange']
export type HistorySuppression = components['schemas']['HistorySuppression']
export type StoredResults = components['schemas']['StoredResults']
export type ServerScanView = components['schemas']['ServerScanView']
export type RootDecision = components['schemas']['RootDecision']
export type RootGrantSummary = components['schemas']['RootGrantSummary']
export type SudoRulesText = components['schemas']['SudoRulesText']
export type WorkAccountSummary = components['schemas']['WorkAccountSummary']
export type WorkCommandSummary = components['schemas']['WorkCommandSummary']
export type RunbookList = components['schemas']['RunbookList']
export type RunbookExplanation = components['schemas']['RunbookExplanation']
export type RunbookView = components['schemas']['RunbookView']
export type RunbookCommandView = components['schemas']['RunbookCommandView']
export type TerminalInfo = components['schemas']['TerminalInfo']
export type WorkOutputText = components['schemas']['WorkOutputText']
export type ServerForm = components['schemas']['ServerForm']
export type ServerRegistration = components['schemas']['ServerRegistration']
export type HostKeySummary = components['schemas']['HostKeySummary']
export type ConnectionTest = components['schemas']['ConnectionTest']
export type Overview = components['schemas']['Overview']
export type ServerStanding = components['schemas']['ServerStandingView']
export type PackageStanding = components['schemas']['PackageStandingView']
export type PlaceStanding = components['schemas']['PlaceStandingView']
export type ServerFixes = components['schemas']['ServerFixes']
export type VulnerabilityText = components['schemas']['VulnerabilityTextView']
export type PackageFix = components['schemas']['PackageFixView']
export type SuppressionsForm = components['schemas']['SuppressionsForm']
export type SuppressionsMade = components['schemas']['SuppressionsMade']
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
export type ClassificationSummary = components['schemas']['ClassificationSummary']
export type ClassificationDetail = components['schemas']['ClassificationDetail']
export type ClassificationStatus = components['schemas']['ClassificationStatus']
export type AttemptSummary = components['schemas']['AttemptSummary']
export type AttemptKind = components['schemas']['AttemptKind']
export type SuppressionSummary = components['schemas']['SuppressionSummary']
export type OpenResultSummary = components['schemas']['OpenResultSummary']
export type LoweringSummary = components['schemas']['LoweringSummary']
export type Exposure = components['schemas']['Exposure']
export type Severity = components['schemas']['Severity']
export type DecisionSummary = components['schemas']['DecisionSummary']
export type Triage = components['schemas']['Triage']

// The server refuses changes without this header, which other sites cannot send (CSRF).
const GUARD = { 'X-Vuln-Agent': '1' }

/**
 * A request that failed. The message is the page's own sentence for it, or the server's words when
 * the page has none.
 */
export class ApiError extends Error {
  /** 0 when no answer came. */
  readonly status: number
  /** The message is a whole sentence of the page: it needs nothing said before it. */
  readonly explained: boolean
  /** What happened, as the server names it. */
  readonly code: string | null
  /** Why signing in was refused (wrong, locked, pending, disabled), for the page to say in its words. */
  readonly outcome: string | null

  constructor(
    status: number,
    message: string,
    { explained = false, code = null, outcome = null }: { explained?: boolean; code?: string | null; outcome?: string | null } = {},
  ) {
    super(message)
    this.status = status
    this.explained = explained
    this.code = code
    this.outcome = outcome
  }
}

/** Wait for the network. When it fails, the browser's own words are in English: say it here. */
export async function reached<T>(waiting: Promise<T>): Promise<T> {
  try {
    return await waiting
  } catch (e) {
    if (e instanceof TypeError || (e instanceof DOMException && e.name === 'TimeoutError')) throw new ApiError(0, i18n.t('errors.network'), { explained: true })
    throw e
  }
}

export async function getJson<T>(path: string): Promise<T> {
  return parse<T>(await reached(fetch(path)))
}

export async function postJson<T>(path: string, body: unknown = {}, signal?: AbortSignal): Promise<T> {
  return parse<T>(await post(path, body, signal))
}

export async function deleteJson(path: string): Promise<void> {
  const response = await reached(fetch(path, { method: 'DELETE', headers: GUARD }))
  if (!response.ok) throw await apiError(response)
}

/** POST for an answer with no body, such as signing out. */
export async function postEmpty(path: string, body: unknown = {}, signal?: AbortSignal): Promise<void> {
  const response = await post(path, body, signal)
  if (!response.ok) throw await apiError(response)
}

/** Start a request whose answer is a stream of server-sent events. */
export async function postStream(path: string, body: unknown, signal?: AbortSignal) {
  const response = await post(path, body, signal)
  if (!response.ok || !response.body) throw await apiError(response)
  return response
}

/** Read a stream of server-sent events. */
export async function getStream(path: string, signal: AbortSignal) {
  const response = await reached(fetch(path, { signal }))
  if (!response.ok || !response.body) throw await apiError(response)
  return response
}

function post(path: string, body: unknown, signal?: AbortSignal) {
  return reached(
    fetch(path, {
      method: 'POST',
      headers: { ...GUARD, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal,
    }),
  )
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
      const code = 'code' in parsed && typeof parsed.code === 'string' ? parsed.code : null
      const words = explain(parsed)
      return new ApiError(response.status, words ?? String(parsed.detail), { explained: words !== null, code, outcome })
    }
  } catch {
    // Not JSON, so not the agent's answer: a proxy in front of it, whose page says nothing useful.
  }
  const { status } = response
  return new ApiError(status, i18n.t(status >= 500 ? 'errors.down' : 'errors.refused'), { explained: true })
}
