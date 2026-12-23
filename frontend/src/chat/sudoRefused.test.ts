import { expect, it } from 'vitest'
import { sudoRefused } from './sudoRefused'

it.each([
  'Reading package lists...\nsudo: a password is required\n',
  'sudo: a terminal is required to read the password; either use the -S option',
  'sudo: no tty present and no askpass program specified',
  'sudo: interactive authentication is required',
  'fixer is not in the sudoers file.',
  "Sorry, user fixer is not allowed to execute '/usr/bin/apt-get update' as root on web1.",
])('tells that sudo refused: %s', (printed) => {
  expect(sudoRefused(printed)).toBe('refused')
})

it('tells a server without sudo apart', () => {
  expect(sudoRefused('bash: line 1: sudo: command not found')).toBe('missing')
  expect(sudoRefused('sh: 1: sudo: not found')).toBe('missing')
})

it.each(['', 'E: Unable to locate package openssl', 'Setting up sudo (1.9.13p3-1) ...', 'the password is required by the app'])(
  'says nothing of other output: %j',
  (printed) => {
    expect(sudoRefused(printed)).toBeNull()
  },
)
