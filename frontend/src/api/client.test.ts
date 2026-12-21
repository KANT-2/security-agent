// @vitest-environment node
import { afterEach, expect, it, vi } from 'vitest'
import '../i18n/i18n'
import { ApiError, getJson, postJson } from './client'

afterEach(() => vi.unstubAllGlobals())

async function failure(answer: () => Promise<Response>): Promise<unknown> {
  vi.stubGlobal('fetch', vi.fn(answer))
  return getJson('/api/servers').then(
    () => null,
    (error: unknown) => error,
  )
}

function json(data: unknown, status: number) {
  return async () => new Response(JSON.stringify(data), { status })
}

it.each([
  ['a code of the server', json({ detail: 'This would leave no administrator', code: 'last_admin' }, 400), '마지막 관리자라서 바꿀 수 없습니다. 다른 사용자를 먼저 관리자로 정해 주세요.'],
  [
    'a server that cannot be reached',
    json({ detail: 'Could not check the host key: timed out (no answer within 10 seconds)', reason: 'timed out' }, 502),
    '서버에 접속하지 못했습니다(시간 초과). 주소와 포트가 맞는지, 서버가 켜져 있는지 확인해 주세요.',
  ],
  ['a form that does not fit', json({ detail: [{ loc: ['body', 'port'], msg: 'Input should be a valid integer' }] }, 422), '입력한 값의 형식이 맞지 않습니다. 빠진 값이 없는지 확인해 주세요.'],
  ['a page of the proxy', async () => new Response('<html>502 Bad Gateway</html>', { status: 502 }), '에이전트가 지금 응답하지 못합니다. 잠시 뒤에 다시 시도해 주세요. (HTTP 502)'],
  ['a refusal that is not the agent’s', async () => new Response('Forbidden', { status: 403 }), '요청을 받아들이지 않았습니다. 페이지를 새로 고친 뒤 다시 시도해 주세요. (HTTP 403)'],
  ['no answer', () => Promise.reject(new TypeError('Failed to fetch')), '에이전트에 연결하지 못했습니다. 인터넷 연결을 확인하고 잠시 뒤에 다시 시도해 주세요.'],
])('tells %s in its own words', async (_, answer, said) => {
  const error = await failure(answer)
  expect(error).toBeInstanceOf(ApiError)
  expect(error).toMatchObject({ message: said, explained: true })
})

it('keeps the words of the server when it has none of its own', async () => {
  for (const body of [{ detail: 'Something new' }, { detail: 'Something new', code: 'something_new' }, { detail: 'Something new', code: 'x.y' }]) {
    expect(await failure(json(body, 400))).toMatchObject({ message: 'Something new', explained: false, status: 400 })
  }
})

it('leaves a request that was stopped as it is', async () => {
  const stopped = new DOMException('The operation was aborted.', 'AbortError')
  vi.stubGlobal('fetch', vi.fn(() => Promise.reject(stopped)))
  await expect(postJson('/api/chat')).rejects.toBe(stopped)
})
