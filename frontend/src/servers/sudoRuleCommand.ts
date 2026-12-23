// A name sudo reads as it is: one in capitals would be an alias. Anything else could change the
// rule, and the administrator pastes this as root (access/sudo_rules.py keeps to the same).
const ACCOUNT = /^[a-z_][a-z0-9_.-]{0,31}$/
const FILE = '/etc/sudoers.d/vuln-agent-work'

/**
 * The command that lets a work account use sudo without a password (REM-01). An approved command
 * has no terminal to type one in. visudo checks the rule before it is put in place, as a broken
 * file there stops sudo for everyone. Null if the account's name cannot be written in a rule.
 */
export function sudoRuleCommand(user: string): string | null {
  if (!ACCOUNT.test(user)) return null
  const rule = `${user} ALL=(ALL:ALL) NOPASSWD: ALL`
  return `sudo sh -c 'umask 077; f=$(mktemp) && echo "${rule}" > "$f" && visudo -cf "$f" && install -o root -g root -m 0440 "$f" ${FILE}; r=$?; rm -f "$f"; exit $r'`
}
