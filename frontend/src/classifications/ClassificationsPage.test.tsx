import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import type { AttemptSummary, ClassificationDetail, ClassificationSummary } from '../api/client'
import { ChatApp } from '../chat/ChatApp'
import { formatTime } from '../chat/resultText'
import { ClassificationsPage } from './ClassificationsPage'
import { askConfirm } from '../common/askConfirm'

vi.mock('../common/askConfirm', () => ({ askConfirm: vi.fn(async () => true) }))

const NONE = { triage: null, decided_by: null, failure: null, error_type: null, failures_in_a_row: null, data_changed: false }
const DECIDED: ClassificationSummary = {
  ...NONE,
  advisory_id: 'CVE-2026-1001',
  category: 'new',
  servers: ['web1', 'db1'],
  status: 'decided',
  triage: 'check_needed',
  decided_by: 'lee',
  data_changed: true,
}
const ANSWERED: ClassificationSummary = { ...NONE, advisory_id: 'CVE-2026-1002', category: 'new', servers: ['web1'], status: 'answered', triage: 'no_further_check' }
const NEEDS_PERSON: ClassificationSummary = {
  ...NONE,
  advisory_id: 'CVE-2026-1003',
  category: 'new',
  servers: ['db1'],
  status: 'needs_person',
  failure: 'refusal',
  failures_in_a_row: 3,
}
const UNCLASSIFIED: ClassificationSummary = {
  ...NONE,
  advisory_id: 'CVE-2026-1004',
  category: 'kev',
  servers: ['mail1'],
  status: 'unclassified',
  failure: 'error',
  error_type: 'TimeoutError',
  failures_in_a_row: 0,
}
const NOT_ASKED: ClassificationSummary = { ...NONE, advisory_id: 'CVE-2026-1005', category: 'kev', servers: [], status: 'not_asked' }
const MALICIOUS: ClassificationSummary = { ...NONE, advisory_id: 'MAL-2026-7', category: 'malicious', servers: ['web1'], status: 'by_code' }
// An answer kept after its event moved to the archive: no kept event holds it.
const KEPT: ClassificationSummary = {
  ...NONE,
  advisory_id: 'CVE-2025-9',
  category: null,
  servers: [],
  status: 'decided',
  triage: 'matching_is_enough',
  decided_by: 'admin',
}
const ROWS = [DECIDED, ANSWERED, NEEDS_PERSON, UNCLASSIFIED, NOT_ASKED, MALICIOUS, KEPT]

// What models and providers wrote, with markup and a Markdown link in it (SEC-06).
const REASON = 'It depends on how the input is used. <img src=x onerror=alert(1)>'
const RETURNED = 'triage: maybe\n[read this](https://example.com/x) <script>alert(1)</script>'
const REFUSAL = 'cyber <b>policy</b>'
const DECIDED_AT = '2026-12-20T03:00:00Z'

const ATTEMPT = { fingerprint: 'f', triage: null, reason: null, returned_text: null, refusal_reason: null, error_type: null, caused_by_request: false }
const ATTEMPTS: Record<string, AttemptSummary[]> = {
  'CVE-2026-1003': [
    { ...ATTEMPT, at: '2026-12-19T01:00:00Z', fingerprint: 'old', current: false, kind: 'answer', triage: 'check_needed', reason: REASON },
    { ...ATTEMPT, at: '2026-12-20T01:00:00Z', current: true, kind: 'invalid', returned_text: RETURNED },
    { ...ATTEMPT, at: '2026-12-20T02:00:00Z', current: true, kind: 'refusal', refusal_reason: REFUSAL },
    { ...ATTEMPT, at: '2026-12-20T03:00:00Z', current: true, kind: 'error', error_type: 'ValueError', caused_by_request: true },
  ],
  'CVE-2026-1004': [{ ...ATTEMPT, at: '2026-12-20T04:00:00Z', current: true, kind: 'error', error_type: 'TimeoutError' }],
}

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status })
}

function detailOf(row: ClassificationSummary, attempts: Record<string, AttemptSummary[]>): ClassificationDetail {
  const decision = row.status === 'decided' && row.triage && row.decided_by ? { triage: row.triage, decided_by: row.decided_by, at: DECIDED_AT } : null
  return { ...row, decision, attempts: attempts[row.advisory_id] ?? [] }
}

type Route = (path: string, init: RequestInit | undefined) => Response | undefined

/**
 * A fake server holding `rows`, which answers and asks again as the API does, with the routes given
 * here first. Like the API, it drops a row no kept event holds once its answer is withdrawn, and
 * answers 404 for a row no kept event holds that has no answer either.
 */
function serve(rows: ClassificationSummary[] = ROWS, route: Route = () => undefined) {
  let list = rows
  const attempts = { ...ATTEMPTS }
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    const response = route(path, init)
    if (response) return response
    const method = init?.method ?? 'GET'
    if (path === '/api/classifications' && method === 'GET') return json(list)
    const one = /^\/api\/classifications\/([^/]+)(?:\/(decision|ask-again))?$/.exec(path)
    const row = one && list.find((r) => r.advisory_id === decodeURIComponent(one[1]))
    if (one && !row && !one[2] && method === 'GET') return json({ detail: 'No kept event holds this vulnerability' }, 404)
    if (one && row && !one[2] && method === 'GET') return json(detailOf(row, attempts))
    if (one && row && one[2] === 'decision' && method === 'POST') {
      const { triage } = JSON.parse(String(init?.body))
      list = list.map((r) => (r === row ? { ...NONE, ...r, status: 'decided', triage, decided_by: 'admin', data_changed: false } : r))
      return json({ triage, decided_by: 'admin', at: '2026-12-21T01:00:00Z' })
    }
    if (one && row && one[2] === 'ask-again' && method === 'POST') {
      list = list
        .filter((r) => r !== row || r.category != null)
        .map((r) => (r === row ? { ...NONE, advisory_id: r.advisory_id, category: r.category, servers: r.servers, status: 'not_asked' } : r))
      delete attempts[row.advisory_id]
      return new Response(null, { status: 204 })
    }
    if (path === '/api/models' || path === '/api/chat' || path === '/api/servers') return json([])
    if (path === '/api/chat/main') return json({ detail: 'There is no administrator yet' }, 404)
    if (path.startsWith('/api/vulnerabilities?')) return json([])
    throw new Error(`Unexpected request ${method} ${path}`)
  })
  vi.stubGlobal('fetch', fetch)
  return fetch
}

function calls(fetch: ReturnType<typeof serve>, method: string, path: string) {
  return fetch.mock.calls.filter(([p, init]) => p === path && (init?.method ?? 'GET') === method)
}

function show(ui: React.ReactNode) {
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>{ui}</QueryClientProvider>)
}

/** Opens the details of a row, where its attempts and the decisions are. */
async function details(user: ReturnType<typeof userEvent.setup>, id: string) {
  const row = await screen.findByRole('listitem', { name: id })
  await user.click(within(row).getByText('자세히'))
  return row
}

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  window.history.replaceState(null, '', '/')
})

it('shows the classifications page to administrators only (WEB-01)', async () => {
  const fetch = serve()
  window.history.replaceState(null, '', '/#/classifications')
  show(<ChatApp user={{ login: 'kim', admin: false }} admin={false} />)
  expect(await screen.findByRole('button', { name: '새 대화' })).toBeInTheDocument()
  expect(screen.queryByRole('heading', { name: '새 취약점 검토', level: 1 })).toBeNull()
  expect(screen.queryByRole('button', { name: '새 취약점 검토' })).toBeNull()
  expect(fetch.mock.calls.some(([path]) => path.startsWith('/api/classifications'))).toBe(false)
})

it('opens the classifications page from the sidebar for an administrator (WEB-01)', async () => {
  serve()
  show(<ChatApp user={{ login: 'admin', admin: true }} admin />)
  await userEvent.click(await screen.findByRole('button', { name: '새 취약점 검토' }))
  expect(await screen.findByRole('heading', { name: '새 취약점 검토', level: 1 })).toBeInTheDocument()
  expect(window.location.hash).toBe('#/classifications')
  expect(await screen.findByRole('listitem', { name: 'CVE-2026-1001' })).toBeInTheDocument()
})

it('lists each vulnerability with its category, servers, status and answer, in the order of the API (AGT-05)', async () => {
  // Whatever else the list held would not be shown: only the fields code made are.
  const leaky = { ...ANSWERED, reason: REASON, note: 'Ask ops first', address: '192.0.2.10' }
  const fetch = serve([DECIDED, leaky, NEEDS_PERSON, UNCLASSIFIED, NOT_ASKED, MALICIOUS, KEPT])
  show(<ClassificationsPage />)
  const decided = await screen.findByRole('listitem', { name: 'CVE-2026-1001' })
  expect(screen.getAllByRole('listitem').map((row) => row.getAttribute('aria-label'))).toEqual(ROWS.map((row) => row.advisory_id))
  const row = (id: string) => within(screen.getByRole('listitem', { name: id }))

  expect(within(decided).getByText('CVE-2026-1001').tagName).toBe('CODE')
  expect(within(decided).getByText('새 취약점')).toBeInTheDocument()
  expect(within(decided).getByText('web1, db1')).toBeInTheDocument()
  expect(within(decided).getByText('관리자가 정함')).toBeInTheDocument()
  expect(within(decided).getByText('답').nextElementSibling).toHaveTextContent('점검 작성 필요')
  expect(within(decided).getByText('정한 관리자').nextElementSibling).toHaveTextContent('lee')
  expect(within(decided).getByText('설명 바뀜')).toBeInTheDocument()
  expect(decided).toHaveTextContent('답을 정한 뒤 취약점 자료(별칭, 패키지, 생태계, 요약 중 하나)가 바뀌었습니다. 다시 묻게 하기 전에는 모델에 다시 묻지 않습니다.')
  expect(screen.getAllByText('설명 바뀜')).toHaveLength(1)

  expect(row('CVE-2026-1002').getByText('모델이 답함')).toBeInTheDocument()
  expect(row('CVE-2026-1002').getByText('답').nextElementSibling).toHaveTextContent('추가 점검 불필요')
  expect(row('CVE-2026-1002').queryByText('정한 관리자')).toBeNull()

  expect(row('CVE-2026-1003').getByText('사람 확인 필요')).toBeInTheDocument()
  expect(row('CVE-2026-1003').getByText('마지막 실패').nextElementSibling).toHaveTextContent('거부')
  expect(row('CVE-2026-1003').getByText('이어진 실패').nextElementSibling).toHaveTextContent('3번')

  expect(row('CVE-2026-1004').getByText('KEV')).toBeInTheDocument()
  expect(row('CVE-2026-1004').getByText('미분류')).toBeInTheDocument()
  expect(row('CVE-2026-1004').getByText('마지막 시도').nextElementSibling).toHaveTextContent('오류 TimeoutError')
  expect(row('CVE-2026-1004').getByText('TimeoutError').tagName).toBe('CODE')
  expect(row('CVE-2026-1004').getByText('이어진 실패').nextElementSibling).toHaveTextContent('0번')

  expect(row('CVE-2026-1005').getByText('아직 묻지 않음')).toBeInTheDocument()
  expect(row('CVE-2026-1005').getByText('걸린 서버').nextElementSibling).toHaveTextContent('없음')
  expect(row('CVE-2026-1005').queryByText('답')).toBeNull()

  expect(row('MAL-2026-7').getByText('악성 패키지')).toBeInTheDocument()
  expect(row('MAL-2026-7').getByText('코드가 답함')).toBeInTheDocument()
  expect(row('MAL-2026-7').getByText('답').nextElementSibling).toHaveTextContent('대조로 충분')

  expect(row('CVE-2025-9').getByText('이벤트 기록 없음')).toBeInTheDocument()
  expect(row('CVE-2025-9').getByText('관리자가 정함')).toBeInTheDocument()
  expect(row('CVE-2025-9').getByText('정한 관리자').nextElementSibling).toHaveTextContent('admin')

  // Nothing a model wrote, no note and no address; the details are not read until opened.
  expect(document.body).not.toHaveTextContent(/onerror|Ask ops|192\.0\.2\.10/)
  expect(document.querySelector('.page img')).toBeNull()
  expect(fetch.mock.calls.map(([path]) => path)).toEqual(['/api/classifications'])
})

it('shows the attempts when opened, with what models wrote apart and as plain text (SEC-06)', async () => {
  const fetch = serve()
  const user = userEvent.setup()
  show(<ClassificationsPage />)
  await screen.findByRole('listitem', { name: 'CVE-2026-1003' })
  expect(calls(fetch, 'GET', '/api/classifications/CVE-2026-1003')).toHaveLength(0)

  const row = await details(user, 'CVE-2026-1003')
  const region = await within(row).findByRole('region', { name: '다시 묻게 한 뒤의 시도' })
  expect(calls(fetch, 'GET', '/api/classifications/CVE-2026-1003')).toHaveLength(1)
  expect(region).toHaveTextContent('모델이나 제공사가 쓴 바깥의 글입니다. 코드가 만든 값이 아니며, 쓴 그대로 보입니다.')
  const attempts = within(region).getAllByRole('listitem')
  expect(attempts).toHaveLength(4)
  expect(attempts[0]).toHaveTextContent(`${formatTime('2026-12-19T01:00:00Z', 'ko')} · 답 · 점검 작성 필요 · 지금 질문이 아닌 시도`)
  expect(attempts[1]).toHaveTextContent('형식 밖의 답 · 지금 질문의 시도')
  expect(attempts[2]).toHaveTextContent('거부 · 지금 질문의 시도')
  expect(attempts[3]).toHaveTextContent('오류 · 지금 질문의 시도')
  expect(within(attempts[3]).getByText('ValueError').tagName).toBe('CODE')
  expect(attempts[3]).toHaveTextContent('요청 때문에 난 오류입니다. 이어진 실패로 셉니다.')

  // Each text from outside sits in its own labelled block, exactly as written.
  const written = (attempt: HTMLElement, label: string) => within(attempt).getByText(label).nextElementSibling
  expect(written(attempts[0], '모델이 쓴 이유')?.tagName).toBe('PRE')
  expect(written(attempts[0], '모델이 쓴 이유')?.textContent).toBe(REASON)
  expect(written(attempts[1], '모델이 돌려준 글')?.textContent).toBe(RETURNED)
  expect(written(attempts[2], '거부 사유')?.textContent).toBe(REFUSAL)
  expect(document.querySelector('.page img, .page script, .page b')).toBeNull()
  expect(within(row).queryByRole('link')).toBeNull()

  // An error the request did not cause is said so.
  const other = await details(user, 'CVE-2026-1004')
  expect(await within(other).findByText(/요청 때문이 아닌 오류입니다/)).toBeInTheDocument()
})

it("shows the administrator's answer with who set it and when (AGT-05)", async () => {
  serve()
  const user = userEvent.setup()
  show(<ClassificationsPage />)
  const row = await details(user, 'CVE-2026-1001')
  const decision = await within(row).findByRole('region', { name: '관리자가 정한 답' })
  expect(within(decision).getByText('답').nextElementSibling).toHaveTextContent('점검 작성 필요')
  expect(within(decision).getByText('정한 관리자').nextElementSibling).toHaveTextContent('lee')
  expect(within(decision).getByText('정한 때').nextElementSibling).toHaveTextContent(formatTime(DECIDED_AT, 'ko'))
  expect(within(row).getByText('다시 묻게 한 뒤의 시도가 없습니다.')).toBeInTheDocument()
  // The answer that stands is picked to start with.
  expect(within(row).getByRole('radio', { name: /점검 작성 필요/ })).toBeChecked()
})

it('sends the answer an administrator picks, with the note trimmed or left out (AGT-05, SEC-04)', async () => {
  const fetch = serve()
  const user = userEvent.setup()
  show(<ClassificationsPage />)
  const row = await details(user, 'CVE-2026-1002')
  const decide = within(row).getByRole('button', { name: '답 정하기' })
  expect(within(row).getByRole('group', { name: '답 정하기' })).toBeInTheDocument()
  expect(within(row).getByRole('radio', { name: /추가 점검 불필요/ })).not.toBeChecked()
  expect(decide).toBeDisabled()

  await user.click(within(row).getByRole('radio', { name: /점검 작성 필요/ }))
  await user.type(within(row).getByLabelText('사유'), '  Ask ops first  ')
  await user.click(decide)
  expect(await screen.findByRole('status')).toHaveTextContent('CVE-2026-1002의 답을 정했습니다: 점검 작성 필요')
  const path = '/api/classifications/CVE-2026-1002/decision'
  const [first] = calls(fetch, 'POST', path)
  expect(JSON.parse(String(first[1]?.body))).toEqual({ triage: 'check_needed', note: 'Ask ops first' })
  expect(new Headers(first[1]?.headers).get('X-Vuln-Agent')).toBe('1')
  // The list is read again: the row is the administrator's answer now. The note is only sent.
  expect(await within(row).findByText('관리자가 정함')).toBeInTheDocument()
  expect(calls(fetch, 'GET', '/api/classifications')).toHaveLength(2)
  expect(within(row).getByLabelText('사유')).toHaveValue('')
  expect(document.body).not.toHaveTextContent('Ask ops first')

  // A note of spaces only is not sent.
  await user.click(within(row).getByRole('radio', { name: /추가 점검 불필요/ }))
  await user.type(within(row).getByLabelText('사유'), '  \n ')
  await user.click(within(row).getByRole('button', { name: '답 정하기' }))
  await waitFor(() => expect(calls(fetch, 'POST', path)).toHaveLength(2))
  expect(JSON.parse(String(calls(fetch, 'POST', path)[1][1]?.body))).toEqual({ triage: 'no_further_check' })
})

it('asks again only after the administrator confirms (AGT-05)', async () => {
  const fetch = serve()
  const user = userEvent.setup()
  show(<ClassificationsPage />)
  const row = await details(user, 'CVE-2026-1001')
  const path = '/api/classifications/CVE-2026-1001/ask-again'
  const confirm = vi.mocked(askConfirm).mockResolvedValue(false)
  await user.click(within(row).getByRole('button', { name: '다시 묻게 하기' }))
  expect(confirm).toHaveBeenCalledWith(
    'CVE-2026-1001을(를) 다시 묻게 할까요? 관리자가 정한 답이 있으면 거두고, 지난 시도는 가립니다. ' +
      '그 뒤 분류를 돌릴 때 이 취약점을 다시 새 취약점이나 KEV로 고르면 묻습니다. ' +
      '분류 모델을 쓸 수 없으면(설정이나 키가 없을 때) 묻지 않고, 쓸 수 있을 때까지 코드가 "대조로 충분"으로 답합니다. ' +
      '가장 최근 분류 실행에 없던 취약점이면 이 목록에서 빠집니다.',
    '다시 묻게 하기',
  )
  expect(calls(fetch, 'POST', path)).toHaveLength(0)
  expect(screen.getByRole('status')).toBeEmptyDOMElement()

  confirm.mockResolvedValue(true)
  await user.click(within(row).getByRole('button', { name: '다시 묻게 하기' }))
  await waitFor(() =>
    expect(screen.getByRole('status')).toHaveTextContent('CVE-2026-1001을(를) 다시 묻게 했습니다. 그 뒤 분류를 돌릴 때 이 취약점을 다시 고르면 묻습니다.'),
  )
  expect(calls(fetch, 'POST', path)).toHaveLength(1)
  expect(new Headers(calls(fetch, 'POST', path)[0][1]?.headers).get('X-Vuln-Agent')).toBe('1')
  // The administrator's answer is withdrawn with it. The row stays, so the focus stays too.
  expect(await within(row).findByText('아직 묻지 않음')).toBeInTheDocument()
  expect(screen.getByRole('status')).not.toHaveFocus()
  expect(within(row).getByRole('button', { name: '다시 묻게 하기' })).toBeInTheDocument()
  expect(within(row).queryByText('설명 바뀜')).toBeNull()
  expect(within(row).queryByRole('region', { name: '관리자가 정한 답' })).toBeNull()
  expect(within(row).getByRole('radio', { name: /점검 작성 필요/ })).not.toBeChecked()
})

it('still says it asked again once the row leaves the list, without reading its details again (AGT-05)', async () => {
  const fetch = serve()
  vi.mocked(askConfirm).mockResolvedValue(true)
  const user = userEvent.setup()
  show(<ClassificationsPage />)
  const kept = await details(user, 'CVE-2025-9')
  await within(kept).findByRole('region', { name: '관리자가 정한 답' })
  await user.click(within(kept).getByRole('button', { name: '다시 묻게 하기' }))
  // Listed only for the administrator's answer, the row leaves with it; the page still says so.
  await waitFor(() => expect(screen.queryByRole('listitem', { name: 'CVE-2025-9' })).toBeNull())
  const status = screen.getByRole('status')
  expect(status).toHaveTextContent('CVE-2025-9을(를) 다시 묻게 했습니다.')
  expect(status).toHaveFocus()
  expect(screen.queryByRole('alert')).toBeNull()
  expect(calls(fetch, 'GET', '/api/classifications/CVE-2025-9')).toHaveLength(1)
  expect(calls(fetch, 'POST', '/api/classifications/CVE-2025-9/ask-again')).toHaveLength(1)
})

it("picks the answer that stands again once the row changes, over the administrator's earlier pick (AGT-05)", async () => {
  serve()
  const user = userEvent.setup()
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={client}>
      <ClassificationsPage />
    </QueryClientProvider>,
  )
  const row = await details(user, 'CVE-2026-1001')
  await within(row).findByRole('region', { name: '관리자가 정한 답' })
  await user.click(within(row).getByRole('radio', { name: /대조로 충분/ }))
  expect(within(row).getByRole('radio', { name: /대조로 충분/ })).toBeChecked()
  // Another administrator sets a different answer, and the list is read again.
  const rows = client.getQueryData<ClassificationSummary[]>(['classifications']) ?? []
  act(() =>
    client.setQueryData(
      ['classifications'],
      rows.map((r) => (r.advisory_id === 'CVE-2026-1001' ? { ...r, triage: 'no_further_check' as const, decided_by: 'kim' } : r)),
    ),
  )
  expect(await within(row).findByRole('radio', { name: /추가 점검 불필요/ })).toBeChecked()
  expect(within(row).getByRole('radio', { name: /대조로 충분/ })).not.toBeChecked()
  // The earlier pick does not come back with the row as it was.
  act(() => client.setQueryData(['classifications'], rows))
  expect(await within(row).findByRole('radio', { name: /점검 작성 필요/ })).toBeChecked()
  expect(within(row).getByRole('radio', { name: /대조로 충분/ })).not.toBeChecked()
})

it('leaves out a note with nothing that prints, as the API would refuse it (SEC-04)', async () => {
  const fetch = serve()
  const user = userEvent.setup()
  show(<ClassificationsPage />)
  const row = await details(user, 'CVE-2026-1002')
  await user.click(within(row).getByRole('radio', { name: /점검 작성 필요/ }))
  await user.type(within(row).getByLabelText('사유'), '\u200b\u00a0\ufeff')
  await user.click(within(row).getByRole('button', { name: '답 정하기' }))
  const path = '/api/classifications/CVE-2026-1002/decision'
  await waitFor(() => expect(calls(fetch, 'POST', path)).toHaveLength(1))
  expect(JSON.parse(String(calls(fetch, 'POST', path)[0][1]?.body))).toEqual({ triage: 'check_needed' })
})

it('puts an ID in the paths only as one part of it (AGT-05)', async () => {
  const odd: ClassificationSummary = { ...NONE, advisory_id: 'RHSA-2024:1234/x?y#z', category: 'new', servers: ['web1'], status: 'answered', triage: 'check_needed' }
  const fetch = serve([odd])
  vi.mocked(askConfirm).mockResolvedValue(true)
  const user = userEvent.setup()
  show(<ClassificationsPage />)
  const row = await details(user, odd.advisory_id)
  const base = '/api/classifications/RHSA-2024%3A1234%2Fx%3Fy%23z'
  await within(row).findByText('다시 묻게 한 뒤의 시도가 없습니다.')
  expect(calls(fetch, 'GET', base)).toHaveLength(1)
  await user.click(within(row).getByRole('radio', { name: /대조로 충분/ }))
  await user.click(within(row).getByRole('button', { name: '답 정하기' }))
  await waitFor(() => expect(calls(fetch, 'POST', `${base}/decision`)).toHaveLength(1))
  await user.click(within(row).getByRole('button', { name: '다시 묻게 하기' }))
  await waitFor(() => expect(calls(fetch, 'POST', `${base}/ask-again`)).toHaveLength(1))
})

it('offers no decisions on what code answers, and only asking again without a kept event (AGT-05)', async () => {
  serve([...ROWS, { ...NONE, advisory_id: 'MAL-2026-9', category: 'malicious', servers: [], status: 'not_asked' }])
  const user = userEvent.setup()
  show(<ClassificationsPage />)
  const malicious = await details(user, 'MAL-2026-7')
  expect(await within(malicious).findByText('다시 묻게 한 뒤의 시도가 없습니다.')).toBeInTheDocument()
  expect(within(malicious).getByText('악성 패키지 기록은 코드가 대조로 충분으로 답합니다. 답을 정하거나 다시 묻게 할 수 없습니다.')).toBeInTheDocument()
  expect(within(malicious).queryByRole('radio')).toBeNull()
  expect(within(malicious).queryByRole('button', { name: /답 정하기|다시 묻게 하기/ })).toBeNull()

  // A malicious package record takes no decision even before code has answered it.
  const waiting = await details(user, 'MAL-2026-9')
  expect(await within(waiting).findByText(/악성 패키지 기록은 코드가 대조로 충분으로 답합니다/)).toBeInTheDocument()
  expect(within(waiting).queryByRole('radio')).toBeNull()
  expect(within(waiting).queryByRole('button', { name: /답 정하기|다시 묻게 하기/ })).toBeNull()

  const kept = await details(user, 'CVE-2025-9')
  expect(await within(kept).findByRole('region', { name: '관리자가 정한 답' })).toBeInTheDocument()
  expect(within(kept).getByText(/이벤트 기록이 남아 있지 않아 답을 정할 수 없습니다/)).toBeInTheDocument()
  expect(within(kept).queryByRole('radio')).toBeNull()
  expect(within(kept).queryByRole('button', { name: '답 정하기' })).toBeNull()
  expect(within(kept).getByRole('button', { name: '다시 묻게 하기' })).toBeEnabled()
})

it('says why the server refused, or could not be read (AGT-05)', async () => {
  serve(ROWS, (path) => {
    if (path.endsWith('/decision')) return json({ detail: 'Only an approved administrator can do this', code: 'admin_only' }, 403)
    if (path.endsWith('/ask-again')) {
      return json({ detail: 'Code answers malicious package records: they take no decision', code: 'classification_by_code' }, 400)
    }
    if (path === '/api/classifications/CVE-2026-1004') return json({ detail: 'Could not reach the database. Try again later.', code: 'database_unavailable' }, 503)
  })
  vi.mocked(askConfirm).mockResolvedValue(true)
  const user = userEvent.setup()
  show(<ClassificationsPage />)
  const row = await details(user, 'CVE-2026-1002')
  await user.click(within(row).getByRole('radio', { name: /대조로 충분/ }))
  await user.click(within(row).getByRole('button', { name: '답 정하기' }))
  // In the page's own words, by the code the server names (#169).
  expect(await within(row).findByRole('alert')).toHaveTextContent('답을 정하지 못했습니다. 관리자만 할 수 있습니다.')
  expect(within(row).getByText('모델이 답함')).toBeInTheDocument()

  await user.click(within(row).getByRole('button', { name: '다시 묻게 하기' }))
  expect(await within(row).findByRole('alert')).toHaveTextContent(
    '다시 묻게 하지 못했습니다. 악성 패키지 기록은 코드가 대조로 충분으로 답합니다. 답을 정하거나 다시 묻게 할 수 없습니다.',
  )
  expect(screen.getByRole('status')).toBeEmptyDOMElement()

  const unread = await details(user, 'CVE-2026-1004')
  expect(await within(unread).findByRole('alert')).toHaveTextContent('자세한 내용을 읽지 못했습니다. 데이터베이스에 연결하지 못했습니다. 잠시 뒤에 다시 시도해 주세요.')
})

it("clears what the page said before once a later decision is refused (AGT-05)", async () => {
  const fetch = serve(ROWS, (path) => {
    if (path === '/api/classifications/CVE-2026-1003/decision') return json({ detail: 'Only an approved administrator can do this', code: 'admin_only' }, 403)
    if (path === '/api/classifications/CVE-2026-1003/ask-again') return json({ detail: 'Only an approved administrator can do this', code: 'admin_only' }, 403)
  })
  vi.mocked(askConfirm).mockResolvedValue(true)
  const user = userEvent.setup()
  show(<ClassificationsPage />)
  const status = await screen.findByRole('status')
  const done = await details(user, 'CVE-2026-1002')
  const refused = await details(user, 'CVE-2026-1003')

  await user.click(within(done).getByRole('radio', { name: /점검 작성 필요/ }))
  await user.click(within(done).getByRole('button', { name: '답 정하기' }))
  await waitFor(() => expect(status).toHaveTextContent('CVE-2026-1002의 답을 정했습니다'))
  await user.click(within(refused).getByRole('radio', { name: /대조로 충분/ }))
  await user.click(within(refused).getByRole('button', { name: '답 정하기' }))
  expect(await within(refused).findByRole('alert')).toHaveTextContent('답을 정하지 못했습니다.')
  expect(status).toBeEmptyDOMElement()

  await user.click(within(done).getByRole('button', { name: '다시 묻게 하기' }))
  await waitFor(() => expect(status).toHaveTextContent('CVE-2026-1002을(를) 다시 묻게 했습니다.'))
  await user.click(within(refused).getByRole('button', { name: '다시 묻게 하기' }))
  expect(await within(refused).findByRole('alert')).toHaveTextContent('다시 묻게 하지 못했습니다.')
  expect(status).toBeEmptyDOMElement()
  expect(calls(fetch, 'POST', '/api/classifications/CVE-2026-1003/ask-again')).toHaveLength(1)
})

it('says why the list cannot be read (AGT-05)', async () => {
  serve(ROWS, (path) =>
    path === '/api/classifications' ? json({ detail: 'Could not reach the database. Try again later.', code: 'database_unavailable' }, 503) : undefined,
  )
  show(<ClassificationsPage />)
  expect(await screen.findByRole('alert')).toHaveTextContent('분류를 읽지 못했습니다. 데이터베이스에 연결하지 못했습니다. 잠시 뒤에 다시 시도해 주세요.')
  expect(document.querySelector('.server-list')).toBeNull()
})

it('says when there is nothing to show yet (AGT-05)', async () => {
  serve([])
  show(<ClassificationsPage />)
  expect(await screen.findByText('검토할 새 취약점이 없습니다.')).toBeInTheDocument()
  expect(screen.getByText(/아직 분류를 돌리지 않았거나/)).toBeInTheDocument()
  expect(document.querySelector('.server-list')).toBeNull()
})

it('finds a vulnerability in a long list by its number or a server', async () => {
  const many = Array.from({ length: 11 }, (_, i) => ({ ...ANSWERED, advisory_id: `CVE-2026-20${10 + i}`, servers: [i === 3 ? 'mail1' : 'web1'] }))
  vi.stubGlobal('fetch', vi.fn(async () => json(many)))
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ClassificationsPage />
    </QueryClientProvider>,
  )
  const box = await screen.findByRole('searchbox', { name: '취약점 번호나 서버 이름으로 찾기' })
  await userEvent.type(box, 'MAIL')
  expect(screen.getByText('CVE-2026-2013')).toBeInTheDocument()
  expect(screen.queryByText('CVE-2026-2012')).toBeNull()
  await userEvent.type(box, 'x')
  expect(screen.getByText('맞는 것이 없습니다.')).toBeInTheDocument()
})
