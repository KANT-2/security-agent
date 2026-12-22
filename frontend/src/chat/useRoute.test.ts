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
  expect(open(link).current[0]).toEqual({ page: 'fix', server: 'web-1.lan', advisory: 'RHSA-2026:1/2' })
  expect(open('#/fix/web1').current[0]).toEqual({ page: 'fix', server: 'web1', advisory: null })
})

it('opens the server when nobody can read the number', () => {
  expect(open('#/fix/web1/%E0%A4%A').current[0]).toEqual({ page: 'fix', server: 'web1', advisory: null })
})

it('keeps the vulnerability in the address', () => {
  const route = open('')
  act(() => route.current[1]({ page: 'fix', server: 'web1', advisory: 'CVE-2026-1' }))
  expect(window.location.hash).toBe('#/fix/web1/CVE-2026-1')
})
