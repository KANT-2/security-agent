import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import App from '../App'

const QR = ['1110', '1000', '0001', '0111']
const CODES = ['K7QPM-WX3RT', 'H2NVD-8EJYC']

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status })
}

/** A fake server in production: signed out until a sign-in with code 123456. */
function serve({ signedIn = null as null | { login: string; admin: boolean }, production = true } = {}) {
  let user = signedIn
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    const body = init?.body ? JSON.parse(String(init.body)) : {}
    if (path === '/api/auth') return json({ production, user })
    if (path === '/api/auth/sign-in') {
      if (body.code === '111111') return json({ detail: 'An administrator has not approved this account yet', outcome: 'pending' }, 403)
      if (body.code === '222222') return json({ detail: 'Too many failed attempts', outcome: 'locked' }, 429)
      if (body.code !== '123456') return json({ detail: 'The login, password or code is wrong', outcome: 'wrong' }, 401)
      user = { login: body.login, admin: false }
      return json({ production: true, user })
    }
    if (path === '/api/auth/sign-out') {
      user = null
      return new Response(null, { status: 204 })
    }
    if (path === '/api/auth/enroll') return json({ token: 'sealed', secret: 'JBSWY3DPEHPK3PXP', qr: QR })
    if (path === '/api/auth/sign-up') return json({ codes: CODES }, 201)
    if (path === '/api/auth/set-up') return json({ codes: CODES })
    if (!user && production) return json({ detail: 'Sign in to use this page' }, 401)
    if (path === '/api/models' || path === '/api/chat') return json([])
    if (path === '/api/chat/main') return json({ detail: 'There is no administrator yet' }, 404)
    throw new Error(`Unexpected request ${init?.method ?? 'GET'} ${path}`)
  })
  vi.stubGlobal('fetch', fetch)
  return fetch
}

function sent(fetch: ReturnType<typeof serve>, path: string) {
  return fetch.mock.calls.filter(([p]) => p === path).map(([, init]) => JSON.parse(String(init?.body)))
}

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  window.history.replaceState(null, '', '/')
})

async function fillSignIn(code: string) {
  await userEvent.type(await screen.findByLabelText('로그인 이름'), 'kim')
  await userEvent.type(screen.getByLabelText('비밀번호'), 'correct horse battery')
  await userEvent.type(screen.getByLabelText('인증 코드'), code)
  await userEvent.click(screen.getByRole('button', { name: '로그인' }))
}

it('asks to sign in first, then opens the chat with signing out (WEB-01)', async () => {
  const fetch = serve()
  render(<App />)
  expect(await screen.findByRole('heading', { name: '로그인', level: 1 })).toBeInTheDocument()
  expect(fetch.mock.calls.map(([path]) => path)).toEqual(['/api/auth'])

  await fillSignIn('123456')
  expect(await screen.findByRole('button', { name: '새 대화' })).toBeInTheDocument()
  expect(sent(fetch, '/api/auth/sign-in')).toEqual([{ login: 'kim', password: 'correct horse battery', code: '123456' }])
  expect(screen.getByText('kim')).toBeInTheDocument()
  // An ordinary user is not shown the administrator's pages.
  expect(screen.queryByRole('button', { name: '서버' })).toBeNull()
  expect(screen.queryByRole('button', { name: '사용자' })).toBeNull()

  await userEvent.click(screen.getByRole('button', { name: '로그아웃' }))
  expect(await screen.findByRole('heading', { name: '로그인', level: 1 })).toBeInTheDocument()
  expect(screen.getByLabelText('로그인 이름')).toHaveValue('')
})

it.each([
  ['000000', '로그인 이름, 비밀번호 또는 코드가 맞지 않습니다. 다시 확인해 주세요.'],
  ['111111', '관리자가 아직 가입을 승인하지 않았습니다.'],
  ['222222', '여러 번 틀려서 잠시 막았습니다. 15분 뒤에 다시 시도하거나, 전에 로그인한 브라우저로 로그인해 주세요. 급하면 관리자에게 설정 코드를 받아 주세요.'],
])('says why signing in was refused in its own words (%s)', async (code, said) => {
  serve()
  render(<App />)
  await fillSignIn(code)
  expect(await screen.findByRole('alert')).toHaveTextContent(said)
  expect(screen.getByLabelText('비밀번호')).toHaveValue('')
})

it('takes the saved recovery codes pasted whole into the code field', async () => {
  const fetch = serve()
  render(<App />)
  await userEvent.type(await screen.findByLabelText('로그인 이름'), 'kim')
  await userEvent.type(screen.getByLabelText('비밀번호'), 'correct horse battery')
  const field = screen.getByLabelText('인증 코드')
  await userEvent.click(field)
  await userEvent.paste(CODES[0])
  expect(field).toHaveValue(CODES[0])
  // The file is one code a line: every code stays, apart and in view, for the server to pick from.
  await userEvent.paste(`${CODES.join('\n')}\n`)
  expect(field).toHaveValue('K7QPM-WX3RT H2NVD-8EJYC')
  await userEvent.click(screen.getByRole('button', { name: '로그인' }))
  await screen.findByRole('alert')
  expect(sent(fetch, '/api/auth/sign-in')).toEqual([
    { login: 'kim', password: 'correct horse battery', code: 'K7QPM-WX3RT H2NVD-8EJYC' },
  ])
})

/** Catches what the page saves through a download link, instead of letting jsdom follow it. */
function saveDownloads() {
  const saved: { name: string; type: string; text: Promise<string> }[] = []
  const blobs = new Map<string, Blob>()
  vi.spyOn(URL, 'createObjectURL').mockImplementation((blob) => {
    const url = `blob:codes-${blobs.size}`
    blobs.set(url, blob as Blob)
    return url
  })
  vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined)
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
    const blob = blobs.get(this.getAttribute('href') ?? '')
    if (blob) saved.push({ name: this.download, type: blob.type, text: blob.text() })
  })
  return saved
}

it('signs up with the QR code for the authenticator app, then shows the recovery codes once', async () => {
  const fetch = serve()
  window.history.replaceState(null, '', '/#/sign-up')
  render(<App />)
  expect(await screen.findByRole('heading', { name: '가입', level: 1 })).toBeInTheDocument()
  await userEvent.type(screen.getByLabelText('로그인 이름'), 'kim')
  await userEvent.type(screen.getByLabelText('비밀번호'), 'short')
  await userEvent.type(screen.getByLabelText('비밀번호 확인'), 'short')
  await userEvent.click(screen.getByRole('button', { name: '다음' }))
  expect(screen.getByRole('alert')).toHaveTextContent('비밀번호는 12자에서 128자까지입니다.')
  await userEvent.clear(screen.getByLabelText('비밀번호'))
  await userEvent.type(screen.getByLabelText('비밀번호'), 'correct horse battery')
  await userEvent.click(screen.getByRole('button', { name: '다음' }))
  expect(screen.getByRole('alert')).toHaveTextContent('두 비밀번호가 다릅니다.')
  expect(sent(fetch, '/api/auth/enroll')).toEqual([])
  await userEvent.clear(screen.getByLabelText('비밀번호 확인'))
  await userEvent.type(screen.getByLabelText('비밀번호 확인'), 'correct horse battery')
  await userEvent.click(screen.getByRole('button', { name: '다음' }))

  // The QR code is drawn here from the server's rows, with the same secret to type in instead.
  const qr = await screen.findByRole('img', { name: '인증 앱에 등록할 QR 코드' })
  expect(qr.tagName.toLowerCase()).toBe('svg')
  expect(qr.querySelector('path')?.getAttribute('d')).toContain('M4 4h1v1h-1z')
  expect(screen.getByText('JBSW Y3DP EHPK 3PXP')).toBeInTheDocument()
  expect(sent(fetch, '/api/auth/enroll')).toEqual([{ login: 'kim' }])
  await userEvent.type(screen.getByLabelText('앱에 나온 코드'), '654321')
  await userEvent.click(screen.getByRole('button', { name: '확인' }))
  expect(sent(fetch, '/api/auth/sign-up')).toEqual([
    { login: 'kim', password: 'correct horse battery', token: 'sealed', code: '654321' },
  ])

  const codes = await screen.findByRole('list')
  expect(within(codes).getAllByRole('listitem').map((item) => item.textContent)).toEqual(CODES)
  const next = screen.getByRole('button', { name: '계속' })
  expect(next).toBeDisabled()

  // The codes can be saved as a text file, made in the page and sent nowhere.
  const saved = saveDownloads()
  const requests = fetch.mock.calls.length
  await userEvent.click(screen.getByRole('button', { name: 'txt 파일로 받기' }))
  expect(fetch.mock.calls).toHaveLength(requests)
  expect(saved).toHaveLength(1)
  expect(saved[0].name).toBe('vuln-agent-recovery-codes-kim.txt')
  expect(saved[0].type).toBe('text/plain;charset=utf-8')
  expect(await saved[0].text).toBe('K7QPM-WX3RT\nH2NVD-8EJYC\n')
  expect(next).toBeDisabled()

  await userEvent.click(screen.getByLabelText('복구 코드를 안전한 곳에 두었습니다'))
  await userEvent.click(next)
  expect(screen.getByRole('heading', { name: '가입을 요청했습니다' })).toBeInTheDocument()
  expect(screen.queryByText(CODES[0])).toBeNull()
})

it('sets a new password and app with a setup code from #/set-up', async () => {
  const fetch = serve()
  window.history.replaceState(null, '', '/#/set-up')
  render(<App />)
  expect(await screen.findByRole('heading', { name: '설정 코드로 다시 정하기', level: 1 })).toBeInTheDocument()
  await userEvent.type(screen.getByLabelText('로그인 이름'), 'kim')
  await userEvent.type(screen.getByLabelText('설정 코드'), 'qx7m-2kpd-w9rt-hc4n')
  await userEvent.type(screen.getByLabelText('새 비밀번호'), 'staple of another horse')
  await userEvent.type(screen.getByLabelText('비밀번호 확인'), 'staple of another horse')
  await userEvent.click(screen.getByRole('button', { name: '다음' }))
  await userEvent.type(await screen.findByLabelText('앱에 나온 코드'), '654321')
  await userEvent.click(screen.getByRole('button', { name: '확인' }))
  await screen.findByRole('heading', { name: '복구 코드' })
  expect(sent(fetch, '/api/auth/set-up')).toEqual([
    { login: 'kim', password: 'staple of another horse', token: 'sealed', code: '654321', setup_code: 'qx7m-2kpd-w9rt-hc4n' },
  ])
})

/** Signing up or setting up, to the point where the app's first code is sent and refused. */
async function sendFirstCode(refused: () => Response | Promise<Response>, screen_: 'sign-up' | 'set-up' = 'sign-up') {
  const fetch = serve()
  const usual = fetch.getMockImplementation()
  fetch.mockImplementation(async (path, init) => (path === `/api/auth/${screen_}` ? refused() : usual!(path, init)))
  window.history.replaceState(null, '', `/#/${screen_}`)
  render(<App />)
  await userEvent.type(await screen.findByLabelText('로그인 이름'), 'kim')
  if (screen_ === 'set-up') await userEvent.type(screen.getByLabelText('설정 코드'), 'QX7M-2KPD-W9RT-HC4N')
  await userEvent.type(screen.getByLabelText(screen_ === 'set-up' ? '새 비밀번호' : '비밀번호'), 'correct horse battery')
  await userEvent.type(screen.getByLabelText('비밀번호 확인'), 'correct horse battery')
  await userEvent.click(screen.getByRole('button', { name: '다음' }))
  await userEvent.type(await screen.findByLabelText('앱에 나온 코드'), '654321')
  await userEvent.click(screen.getByRole('button', { name: '확인' }))
  return screen.findByRole('alert')
}

it('says in its own words that the code of the authenticator app is wrong, and what to do', async () => {
  const alert = await sendFirstCode(() =>
    json({ detail: "The code does not match the authenticator app: check the app's time", code: 'code_mismatch' }, 400),
  )
  expect(alert).toHaveTextContent(/^인증 코드가 맞지 않습니다\. .*6자리 코드를 다시 넣어 주세요\..*날짜와 시간/)
  expect(alert).not.toHaveTextContent(/[Tt]he code/)
  // The app stays on the page, to try the next code.
  expect(screen.getByLabelText('앱에 나온 코드')).toHaveValue('')
})

it('goes back to the login name when it is taken, with what was typed still there', async () => {
  const alert = await sendFirstCode(() => json({ detail: "The login 'kim' is taken", code: 'login_taken' }, 400))
  expect(alert).toHaveTextContent('이미 쓰고 있는 로그인 이름입니다. 다른 이름을 넣어 주세요.')
  expect(screen.getByLabelText('로그인 이름')).toHaveValue('kim')
  expect(screen.getByLabelText('비밀번호')).toHaveValue('correct horse battery')
})

it('goes back to the setup code when it is wrong', async () => {
  const alert = await sendFirstCode(
    () => json({ detail: 'The login, password or code is wrong', outcome: 'wrong' }, 401),
    'set-up',
  )
  expect(alert).toHaveTextContent('로그인 이름이나 설정 코드가 맞지 않습니다.')
  expect(screen.getByLabelText('설정 코드')).toHaveValue('QX7M-2KPD-W9RT-HC4N')
})

it('says the reason of the server when the page has no words for it', async () => {
  const alert = await sendFirstCode(() => json({ detail: 'Something new' }, 400))
  expect(alert).toHaveTextContent('처리하지 못했습니다. Something new')
})

it('goes back to signing in when a session ends', async () => {
  serve({ signedIn: { login: 'kim', admin: false } })
  render(<App />)
  expect(await screen.findByRole('button', { name: '새 대화' })).toBeInTheDocument()
  // The server ends the session, as after 12 hours: the next request is refused.
  vi.mocked(fetch).mockImplementation(async (path) =>
    path === '/api/auth' ? json({ production: true, user: null }) : json({ detail: 'Sign in to use this page' }, 401),
  )
  await userEvent.click(screen.getByRole('button', { name: '설정' }))
  expect(await screen.findByRole('heading', { name: '로그인', level: 1 })).toBeInTheDocument()
})

it('says that development needs no sign-in, and acts as the first administrator', async () => {
  serve({ production: false, signedIn: { login: 'admin', admin: true } })
  render(<App />)
  expect(await screen.findByText(/개발 모드: 로그인 없이 열려 있고/)).toBeInTheDocument()
  expect(screen.getByRole('button', { name: '서버' })).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: '로그아웃' })).toBeNull()
})
