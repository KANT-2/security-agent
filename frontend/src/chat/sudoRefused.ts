// What sudo and sudo-rs print when they would have asked for a password, or when no rule allows the
// account the command. In English: an approved command runs without a language of its own, and one
// that prints another language only goes without the notice.
const REFUSED = [
  /^sudo: .*(password is required|terminal is required|no tty present|authentication is required)/m,
  /is not in the sudoers file/m,
  /^sorry, user \S+ (is not allowed to|may not run)/im,
]
const MISSING = /sudo: (command )?not found/m

/** Why sudo did not run something, read from what a command printed. Null if it does not say so. */
export function sudoRefused(printed: string): 'refused' | 'missing' | null {
  if (MISSING.test(printed)) return 'missing'
  return REFUSED.some((each) => each.test(printed)) ? 'refused' : null
}
