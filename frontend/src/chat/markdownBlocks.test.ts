import { expect, it } from 'vitest'
import { markdownBlocks } from './markdownBlocks'

it('starts a block at an unindented line after a blank line', () => {
  expect(markdownBlocks('One\nstill one\n\nTwo\n\n| a |\n|---|\n| 1 |')).toEqual(['One\nstill one\n', 'Two\n', '| a |\n|---|\n| 1 |'])
})

it('keeps fenced code whole, blank lines and all', () => {
  // A shorter fence inside does not close it.
  const code = '````\nfirst\n\n```\nstill code\n````'
  expect(markdownBlocks(`Before\n\n${code}\n\nAfter`)).toEqual(['Before\n', `${code}\n`, 'After'])
  expect(markdownBlocks('~~~\na\n\nb')).toEqual(['~~~\na\n\nb'])
})

it('keeps what is indented under a list item with it', () => {
  expect(markdownBlocks('- item\n\n  more of it\n\nNext')).toEqual(['- item\n\n  more of it\n', 'Next'])
})

it('does not split text whose footnotes or links are defined elsewhere', () => {
  expect(markdownBlocks('See[^1].\n\n[^1]: Note')).toEqual(['See[^1].\n\n[^1]: Note'])
  expect(markdownBlocks('See [the advisory][a].\n\n[a]: https://example.com')).toHaveLength(1)
})

it('loses nothing', () => {
  const text = '# Title\n\nText\n\n\n```\n\n```\n\n  indented\n\nEnd\n'
  expect(markdownBlocks(text).join('\n')).toBe(text)
})
