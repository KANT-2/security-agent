import { render } from '@testing-library/react'
import { expect, it } from 'vitest'
import { SourceView } from './SourceView'

const lines = () => [...document.querySelectorAll('.line')].map((line) => line.textContent)
const comments = () => [...document.querySelectorAll('.line-comment')].map((comment) => comment.textContent)

it('shows every line whole, with comments apart from the code', () => {
  render(<SourceView source={'// Only root.\nfact("url") != "http://a" // because\nfact("a") / 2'} before={null} />)
  expect(lines()).toEqual(['// Only root.', 'fact("url") != "http://a" // because', 'fact("a") / 2'])
  expect(comments()).toEqual(['// Only root.', '// because'])
})

it('keeps the numbers of the source when removed lines are between', () => {
  render(<SourceView source={'a\nc'} before={'a\nb'} />)
  const marked = [...document.querySelectorAll('.line')].map((line) => [line.className, line.textContent])
  expect(marked).toEqual([
    ['line line-same', ' a'],
    ['line line-removed', '−b'],
    ['line line-added', '+c'],
  ])
})
