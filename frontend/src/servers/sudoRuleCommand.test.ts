import { expect, it } from 'vitest'
import { sudoRuleCommand } from './sudoRuleCommand'

it('checks the rule before it is put in place (REM-01)', () => {
  const command = sudoRuleCommand('fixer')!
  expect(command).toContain('"fixer ALL=(ALL:ALL) NOPASSWD: ALL"')
  expect(command.indexOf('visudo -cf')).toBeLessThan(command.indexOf('install '))
  expect(sudoRuleCommand('svc.fix-01')).toContain('"svc.fix-01 ALL=')
})

it.each(["fixer'; id #", 'fixer x', '%wheel', '#0', 'ALL', 'ADMINS', '-s', '$(id)', 'a\nb', '', '한글'])(
  'builds no command for the account %j',
  (user) => {
    expect(sudoRuleCommand(user)).toBeNull()
  },
)
