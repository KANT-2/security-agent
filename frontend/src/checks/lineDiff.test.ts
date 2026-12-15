import { expect, it } from 'vitest'
import { lineDiff } from './lineDiff'

it('marks only the lines that changed', () => {
  const before = 'a\nport 23 is open\nc'
  const after = 'a\nport 23 or 2323 is open\nc\nd'
  expect(lineDiff(before, after)).toEqual([
    { kind: 'same', text: 'a' },
    { kind: 'removed', text: 'port 23 is open' },
    { kind: 'added', text: 'port 23 or 2323 is open' },
    { kind: 'same', text: 'c' },
    { kind: 'added', text: 'd' },
  ])
})

it('keeps a text that did not change', () => {
  expect(lineDiff('x\ny', 'x\ny').every((line) => line.kind === 'same')).toBe(true)
})
