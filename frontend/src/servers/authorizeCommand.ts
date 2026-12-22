// What the agent writes: a scan or work account checked at registration, and the public line of a key it
// made. Anything else is never put in a command, because the administrator pastes it as root.
const ACCOUNT = /^[A-Za-z0-9._][A-Za-z0-9._-]{0,31}$/
// Only a work account's key may have a terminal, for the shell (REM-02).
const LINE = /^(restrict ssh-ed25519 [A-Za-z0-9+/]+={0,2} vuln-agent|restrict,pty ssh-ed25519 [A-Za-z0-9+/]+={0,2} vuln-agent-work)$/

/**
 * The command that adds the public line of the agent's key to the account's authorized_keys
 * (#115). It runs on the server as the account itself, so the file and folder are its own and
 * only it can read them, as sshd requires. Null if the account or the line is not one the agent
 * wrote: then only the line is shown.
 */
export function authorizeCommand(user: string, line: string): string | null {
  if (!ACCOUNT.test(user) || !LINE.test(line)) return null
  return `sudo -H -u ${user} sh -c 'umask 077; mkdir -p ~/.ssh; echo "${line}" >> ~/.ssh/authorized_keys'`
}
