import { act, renderHook } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'
import { fixLink, useRoute } from './useRoute'

afterEach(() => window.history.pushState(null, '', '/'))

function open(hash: string) {
  window.location.hash = hash
  return renderHook(() => useRoute()).result
}

it('reads the server and the vulnerability a link names, whatever its number holds (#209)', () => {
  const link = fixLink('web-1.lan', 'RHSA-2026:1/2')
  expect(open(link).current[0]).toEqual({ page: 'server', server: 'web-1.lan', tab: 'results', advisory: 'RHSA-2026:1/2' })
  expect(open('#/fix/web1').current[0]).toEqual({ page: 'server', server: 'web1', tab: 'results', advisory: null })
})

it('opens the server when nobody can read the number', () => {
  expect(open('#/fix/web1/%E0%A4%A').current[0]).toEqual({ page: 'server', server: 'web1', tab: 'results', advisory: null })
})

it('keeps the vulnerability in the address', () => {
  const route = open('')
  act(() => route.current[1]({ page: 'server', server: 'web1', tab: 'results', advisory: 'CVE-2026-1' }))
  expect(window.location.hash).toBe('#/fix/web1/CVE-2026-1')
})

it('still opens the addresses servers had before they had one page', () => {
  expect(open('#/history/web1').current[0]).toEqual({ page: 'server', server: 'web1', tab: 'history', advisory: null })
  expect(open('#/collected/web1').current[0]).toEqual({ page: 'server', server: 'web1', tab: 'collected', advisory: null })
})

it('tells the list of servers from one server, and a new conversation from the first page', () => {
  expect(open('#/servers').current[0]).toEqual({ page: 'servers', state: null })
  expect(open('#/servers?state=high').current[0]).toEqual({ page: 'servers', state: 'high' })
  expect(open('#/servers?state=odd').current[0]).toEqual({ page: 'servers', state: null })
  expect(open('#/servers/web1/settings').current[0]).toEqual({ page: 'server', server: 'web1', tab: 'settings', advisory: null })
  expect(open('#/new').current[0]).toEqual({ page: 'chat', conversation: null })
  expect(open('').current[0]).toEqual({ page: 'home' })
  expect(open('#/checks/a%20b').current[0]).toEqual({ page: 'checks', find: 'a b' })
})
