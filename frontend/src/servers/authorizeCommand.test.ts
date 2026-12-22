import { expect, it } from 'vitest'
import { authorizeCommand } from './authorizeCommand'

const LINE = 'restrict ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq/U0s+TnUq1Yk9zG1jWbqLzP7rB2h8kxQ4H vuln-agent'

it('adds the line as the scan account, so the file is its own (#115)', () => {
  expect(authorizeCommand('scan', LINE)).toBe(
    `sudo -H -u scan sh -c 'umask 077; mkdir -p ~/.ssh; echo "${LINE}" >> ~/.ssh/authorized_keys'`,
  )
  expect(authorizeCommand('svc.scan-01', LINE)).toContain('-u svc.scan-01 ')
  // The key of a work account (REM-01).
  const work = `${LINE.replace('restrict', 'restrict,pty')}-work`
  expect(authorizeCommand('fixer', work)).toContain(`"${work}"`)
})

it.each([
  ['an account that is no name', "scan'; id #", LINE],
  ['an account that is an option', '-s', LINE],
  ['an account with a space', 'scan x', LINE],
  ['a line with a quote', 'scan', `${LINE}"`],
  ['a line with a command', 'scan', LINE.replace('vuln-agent', '$(id)')],
  ['a line without restrict', 'scan', LINE.replace('restrict ', '')],
  ['a scan key with a terminal', 'scan', LINE.replace('restrict', 'restrict,pty')],
  ['a line of another key type', 'scan', LINE.replace('ssh-ed25519', 'ssh-rsa')],
  ['two lines', 'scan', `${LINE}\n${LINE}`],
])('builds no command for %s', (_, user, line) => {
  expect(authorizeCommand(user, line)).toBeNull()
})
