import { render, screen } from '@testing-library/react'
import { expect, it } from 'vitest'
import { AssistantText } from './AssistantText'

it('shows HTML the model wrote as text and never runs it', () => {
  // WEB-01, SEC-06
  const text = 'Add **this** to <Directory /var/www>\n\n<script>alert(1)</script> <img src=x onerror="alert(1)">'
  const { container } = render(<AssistantText text={text} />)
  expect(container.querySelector('script, img')).toBeNull()
  expect(screen.getByText('this').tagName).toBe('STRONG')
  expect(container.textContent).toContain('<Directory /var/www>')
  expect(container.textContent).toContain('<script>alert(1)</script>')
})

it('drops links to scripts', () => {
  render(<AssistantText text="[open](javascript:alert(1))" />)
  expect(screen.getByText('open').getAttribute('href') ?? '').not.toContain('javascript')
})

it('shows tables, and HTML inside them stays text', () => {
  const { container } = render(<AssistantText text={'| 서버 | 판정 |\n|---|---|\n| web1 | <b>취약</b> |'} />)
  expect(screen.getByRole('table')).toHaveTextContent('web1')
  expect(container.querySelector('b')).toBeNull()
  expect(screen.getByRole('table')).toHaveTextContent('<b>취약</b>')
})

it('shows an answer split into blocks as one, code and lists kept whole', () => {
  const text = [
    'First paragraph.',
    '',
    '```sh',
    'grep telnet /etc/services',
    '',
    'echo done',
    '```',
    '',
    '1. Collect',
    '',
    '   again later',
    '2. Judge',
  ].join('\n')
  const { container } = render(<AssistantText text={text} />)
  expect(container.querySelectorAll('pre')).toHaveLength(1)
  expect(container.querySelector('pre')).toHaveTextContent('grep telnet /etc/services echo done')
  expect(container.querySelectorAll('ol')).toHaveLength(1)
  expect(container.querySelector('ol')).toHaveTextContent('again later')
})
